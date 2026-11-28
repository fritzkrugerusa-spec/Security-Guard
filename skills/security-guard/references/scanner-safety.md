# External scanner safety

Detect the executable and version before use. Invoke a fixed executable with an argument array, never a shell string. Set time and output limits. Prefer structured output. Treat output as untrusted, redact it before logs or AI context, and retain nonzero exit details without assuming every nonzero status is a tool failure.

Do not install missing executables without consent. Do not execute package lifecycle scripts. Do not validate discovered credentials against external services. Online advisory checks may send only ecosystem, package name, and version after explicit authorization.
