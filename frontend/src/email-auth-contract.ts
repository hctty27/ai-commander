/** Semantic UI boundary only. No network, routing, token storage or feature enablement here. */
export type EmailAuthEntry = 'login' | 'verify' | 'reset';
export type EmailAuthAction =
  | { kind:'login'; email:string; password:string }
  | { kind:'register'|'reset-request'; email:string; locale:'en'|'zh-CN' }
  | { kind:'verify'|'reset'; password:string };
export type EmailAuthResult =
  | { result:'authenticated'|'accepted'|'completed' }
  | { result:'error'; reason:'invalid_credentials'|'invalid_link'|'rate_limited'|'unavailable' };
export type EmailAuthSubmit = (action:EmailAuthAction)=>Promise<EmailAuthResult>;

/** Values must come from a verified server session; never infer link eligibility from email. */
export type VerifiedAccountIdentity={email:string;provider:'google'|'email';googleLink:'available'|'linked'|'unavailable'};
export type GoogleLinkSubmit=(email:string,password:string)=>Promise<'redirecting'|'invalid_credentials'|'rate_limited'|'unavailable'>;
