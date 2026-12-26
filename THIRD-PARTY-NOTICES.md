# Third-party notices

Sekvyr includes material from the following projects. The licenses of the
libraries built into it are shipped inside the images:

- frontend: `/usr/share/nginx/html/licenses.json`, also served by the panel as
  `/licenses.json` (React and the QR code library);
- backend: the `dist-info` folders of the installed Python packages;
- operator: `/THIRD-PARTY-LICENSES`;
- caddy: `/usr/share/licenses/sekvyr-caddy/THIRD-PARTY-LICENSES`;
- agent: `/usr/share/licenses/go/LICENSE`, the agent uses only the Go standard
  library.

## DB-IP IP to Country Lite

IP Geolocation by DB-IP: https://db-ip.com

Used for the offline country lookup of servers (`backend/app/data/geoip.csv.gz`).
Licensed under the Creative Commons Attribution 4.0 International License
(CC BY 4.0): https://creativecommons.org/licenses/by/4.0/

## flag-icons

Country flag images (`frontend/public/flags`), https://github.com/lipis/flag-icons

The MIT License (MIT)

Copyright (c) 2013 Panayiotis Lipiridis

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
