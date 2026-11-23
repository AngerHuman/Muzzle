export interface SecretModes {
  plain: boolean;
  inject: boolean;
  rest: boolean;
}

export interface SecretRecord {
  id: string;
  key: string;
  maskedValue: string;
  modes: SecretModes;
  allowedDomains: string[];
  allowedBins: string[];
  updatedAt: string;
}

export interface SecretRow {
  id: string;
  key: string;
  value: string;
  plain: number;
  inject: number;
  rest: number;
  allowed_domains: string;
  allowed_bins: string;
  created_at: string;
  updated_at: string;
}
