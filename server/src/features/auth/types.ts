export interface SessionUser {
  name: string;
  role: string;
}

export interface AdminIdentity {
  user: SessionUser;
  expiresAt: string;
}

export interface LoginResponse {
  user: SessionUser;
  expiresAt: string;
}

export interface SessionResponse extends LoginResponse {
  authenticated: true;
}
