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
