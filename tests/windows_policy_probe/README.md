# Bounded Windows parser-only proof

Not a product permission policy. No code here links into the device agent.
PowerShell uses fixed System32 Windows PowerShell in a hosted runner, with a fixed
parse-only worker, no profile, and bounded JSON. It never runs provided commands.
The CMD segment never invokes cmd.exe. It tokenizes a small static grammar.
Neither segment treats original "unseen" or malformed PowerShell/CMD-quote
"allowed" as authorization. Unsupported is distinct from matched.

Gold: all 47 actual original v0.3.9 logged rows from run 52072614800 job
161010662438; the original printed its complete report at 07:04:56 UTC and
later timed out in fixture shutdown. A separate repeat requires same rows and
explicit cleanup before success. Exact frozen source:
f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4 (MIT).
The initial supported subset is 12 PowerShell + 13 CMD labels. Unknown
profiles, alias binding, arbitrary wrappers, dynamic commands, function scope,
CMD conditional/for/call/start/inline and broader grammar remain unverified.
