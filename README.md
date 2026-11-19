# 367-nginx-chunked-size
Final project for CS 367 Reverse Engineering &amp; Exploit Development. Recreation of exploit for CVE-2013-2028


## The Bug
The bug is in the function `ngx_http_parse_chunked` in `src/http/ngx_http_parse.c`
