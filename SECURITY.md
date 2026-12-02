# Security policy

crew-redact hides secrets, so a flaw in it can let a secret through.

## Reporting a vulnerability

Do not open a public issue or pull request for a suspected vulnerability. Report it privately through
GitHub's "Report a vulnerability" button on this repository's Security tab (private vulnerability
reporting). Include the crew-redact version, a description of the problem and, if you can, a minimal
input that shows it. Never include a real credential: use an obviously fake value.

We aim to acknowledge a report within a few working days and to tell you what we decide.

## Supported versions

Only the latest release receives security fixes.

## Scope

In scope: input that holds a secret in a known name or shape and is not hidden, and input that makes
a function run far longer than its documented bounds. Out of scope: secrets with no known name or
shape (use the random-text check or your own names), and how an application uses the output.
