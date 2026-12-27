# Common passwords

`common.bin` holds the first five bytes of the SHA-256 of 20,000 often used
passwords of 12 characters or more, in lower case, sorted. Hashes keep the
passwords themselves out of the repository and the binary; five bytes refuse a
good password by accident about once in 55 million.

The source is the frequency list `xato-net-10-million-passwords-1000000.txt` of
SecLists (MIT licence, Daniel Miessler). To build the file again:

```bash
python3 crates/auth/data/build.py xato-net-10-million-passwords-1000000.txt
```
