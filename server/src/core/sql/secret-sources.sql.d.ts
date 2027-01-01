// Type declaration for the Bun text import of the sibling .sql file
// (`import sql from "./x.sql" with { type: "text" }` yields the file content).
// Per-file rather than one ambient "*.sql" declaration so the typing travels
// with the import graph into every workspace program that compiles db.ts.
declare const source: string;
export default source;
