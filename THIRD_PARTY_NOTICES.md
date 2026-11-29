# Third-party notices

Part of `iocs/artex-iocs.csv` is derived from ThreatDefence/agentic-attack-detections (`iocs/indicators.csv`, commit 12e37af), distributed under the MIT License:

```text
MIT License

Copyright (c) 2026 ThreatDefence Pty Ltd and contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```


## Wazuh decoder (GPLv2)

`wazuh/decoders/0375-web-accesslog_decoders.xml` is a modified copy of
`ruleset/decoders/0375-web-accesslog_decoders.xml` from wazuh/wazuh (tag v4.14.8),
Copyright (C) 2015, Wazuh Inc. and Copyright (C) 2009 Trend Micro Inc., distributed
under the GNU General Public License version 2. The copy keeps the original header
and stays under GPLv2; it is not covered by this repository's MIT License. The only
change is one added sibling decoder, described in the comment at the top of the file.
