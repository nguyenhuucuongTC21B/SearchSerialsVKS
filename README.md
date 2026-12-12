
# SearchSerialsVKS

Enterprise Security Audit Platform - Go Edition

## Overview

SearchSerialsVKS is a desktop security auditing
application for authorized web applications.

## Features

- URL Scanner
- Batch Scanner
- Serial and License Analyzer
- Login Analyzer
- Permission Analyzer
- HTTP Security Header Audit
- SQLite Scan History
- JSON / CSV / PDF Reports
- Dark Cyber Desktop UI
- Vietnamese / English interface

## Requirements

- Go 1.24+
- GCC / MinGW-w64
- Windows 10 or Windows 11 64-bit

## Installation

Clone the repository:

    git clone https://github.com/nguyenhuucuongTC21B/SearchSerialsVKS.git

Enter project directory:

    cd SearchSerialsVKS

Install dependencies:

    go mod tidy

Run application:

    go run ./cmd/searchserialsvks

## Build

Run:

    build.bat

Output:

    dist/SearchSerialsVKS.exe

## Troubleshooting

If the process appears in Task Manager but no window is visible, check:

    %TEMP%\SearchSerialsVKS-startup.log

The log records whether startup reached the Fyne event loop. Database initialization runs after the UI starts so a slow or unavailable user-data directory does not prevent the window from opening.

## Security

Only scan systems for which you have
explicit authorization.

The scanner performs limited passive checks.
It does not bypass authentication,
guess passwords or generate license keys.

Findings are indicators requiring manual validation.

## License

MIT
