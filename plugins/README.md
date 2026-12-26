# Your own connectors and formats

Files in this folder are loaded by the backend, the collector and the inputs when they start. See
[Plugins](../docs/NORMALIZER_GUIDE.md#plugins) for an example of each kind.

- The name of a file has lower-case letters, digits and underscores, and ends with `.py`.
- The code runs with the rights of the service. Put only code here that you have read.
- Nothing here is part of the repository: `.gitignore` leaves out everything except this file.
