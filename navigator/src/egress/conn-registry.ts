/**
 * Canonical ingress connection registry: the single iterable source of truth
 * for every live egress-ingress connection book (F22 — the manual
 * preTlsConns/preAuthConns counters and the non-iterable WeakMap books are
 * replaced by this module).
 *
 * The registry owns three structures:
 * - `books`: the canonical iterable Set of live connection books. The global
 *   pre-TLS / pre-auth counts are DERIVED by iterating it, so a book is
 *   counted exactly when it is in the Set in that phase — no manual counter
 *   and no counted flag can drift out of sync across mutation sites.
 * - `bySocket`: socket -> book lookup. Both the raw TCP socket and the
 *   wrapped TLS socket of one connection map to the SAME book, preserving
 *   the ingress lookup semantics (phase-1 handlers look up by req.socket,
 *   then by the upgrade event socket).
 * - `allConns`: every live socket, destroyed by destroyAll() at stop().
 *
 * A book leaves the canonical Set when its last socket is released, or when
 * finishBook() is called explicitly (a connection destroyed over the
 * pre-auth cap must leave the pre-TLS count without entering pre-auth, before
 * its sockets finish closing).
 */
import net from "node:net";

/** Connection phases of an ingress book, in lifecycle order. */
export type IngressConnPhase = "pre-tls" | "pre-auth" | "ready" | "stream" | "media";

/**
 * Per-connection bookkeeping shared between the raw handler and phase 1.
 * `session` is generic: the ingress instantiates the registry with its own
 * SessionState type (this module must not import the ingress).
 */
export interface IngressConnBook<TSession = unknown> {
  phase: IngressConnPhase;
  session: TSession | null;
  authed: boolean;
  phase1Timer: ReturnType<typeof setTimeout> | null;
  /** Live sockets mapped to this book (the raw socket + the wrapped TLS socket). */
  readonly sockets: Set<net.Socket>;
}

export class IngressConnRegistry<TSession = unknown> {
  /** Canonical iterable set of live books — the phase counts derive from it. */
  private readonly books = new Set<IngressConnBook<TSession>>();
  /** Socket -> book; the raw and wrapped TLS sockets of a connection share one book. */
  private readonly bySocket = new Map<net.Socket, IngressConnBook<TSession>>();
  /** Every live ingress socket (raw, pre-auth, pooled, active) — destroyed at stop. */
  private readonly allConns = new Set<net.Socket>();

  /** Live raw connections still pre-TLS-handshake (derived). */
  get preTlsCount(): number {
    return this.countPhase("pre-tls");
  }

  /** Live post-handshake pre-phase-1-auth connections (derived). */
  get preAuthCount(): number {
    return this.countPhase("pre-auth");
  }

  /** Live book count (tests + health introspection). */
  get size(): number {
    return this.books.size;
  }

  private countPhase(phase: IngressConnPhase): number {
    let count = 0;
    for (const book of this.books) {
      if (book.phase === phase) count += 1;
    }
    return count;
  }

  /**
   * Track a freshly accepted raw TCP socket: create its book in the
   * "pre-tls" phase and map the raw socket to it.
   */
  trackRaw(rawSock: net.Socket): IngressConnBook<TSession> {
    const book: IngressConnBook<TSession> = {
      phase: "pre-tls",
      session: null,
      authed: false,
      phase1Timer: null,
      sockets: new Set([rawSock]),
    };
    this.books.add(book);
    this.bySocket.set(rawSock, book);
    this.allConns.add(rawSock);
    return book;
  }

  /**
   * Map the wrapped TLS socket of a tracked connection to the same book
   * (typed as net.Socket: the registry stores and looks up sockets only).
   */
  attachTls(book: IngressConnBook<TSession>, tlsSock: net.Socket): void {
    book.sockets.add(tlsSock);
    this.bySocket.set(tlsSock, book);
    this.allConns.add(tlsSock);
  }

  /** The book a socket belongs to (raw or wrapped TLS); undefined when unknown or released. */
  lookup(sock: net.Socket): IngressConnBook<TSession> | undefined {
    return this.bySocket.get(sock);
  }

  /** Move a book to a new lifecycle phase; the derived counts re-derive automatically. */
  transition(book: IngressConnBook<TSession>, phase: IngressConnPhase): void {
    book.phase = phase;
  }

  /**
   * Release one socket of a connection (close path). When the book has no
   * live sockets left it is finished and leaves the canonical Set, so the
   * derived counts drop exactly once (Set/Map semantics make repeats no-ops).
   */
  releaseSocket(sock: net.Socket): void {
    const book = this.bySocket.get(sock);
    this.bySocket.delete(sock);
    this.allConns.delete(sock);
    if (book === undefined) return;
    book.sockets.delete(sock);
    if (book.sockets.size === 0) this.finishBook(book);
  }

  /**
   * Finish a book: clear the phase-1 header timer and remove the book from
   * the canonical Set. Idempotent. Called automatically by releaseSocket on
   * the last socket; called explicitly when a connection must leave the
   * counts before its sockets finish closing (the pre-auth cap destroy).
   */
  finishBook(book: IngressConnBook<TSession>): void {
    if (book.phase1Timer !== null) {
      clearTimeout(book.phase1Timer);
      book.phase1Timer = null;
    }
    this.books.delete(book);
  }

  /** Destroy every live socket (stop() teardown; retains the allConns cleanup). */
  destroyAll(): void {
    for (const sock of [...this.allConns]) {
      sock.destroy();
    }
  }
}
