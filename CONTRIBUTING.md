# Contributing

Use a feature branch, add tests, and run the unit suite before submitting a pull request. Keep dependencies minimal, prefer explicit timeouts and bounded behavior, and do not add auth bypass, credential collection or unbounded scanning. Avoid raw secrets in fixtures. Treat all target-provided values as untrusted and escape them in reports. Explain limitations and preserve the distinction between observed configuration and exploitable vulnerability.
