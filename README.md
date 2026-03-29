# pam-sudo-token

Grant temporary sudo access to programs using a token (`env SUDO_TOKEN=xxx`) instead of a password.

```console
$ make
$ sudo make install
$ sudo sudo-token grant
$ env SUDO_TOKEN=whatever sudo ls /root
```
