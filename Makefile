CC      = gcc
CFLAGS  = -O2 -Wall -Wextra -Werror
LDLIBS  = -lcrypto

PAM_DIR  ?= /usr/lib/security
PREFIX   ?= /usr/local
DESTDIR  ?=

.PHONY: all clean install uninstall

all: pam_sudo_token.so sudo-token

pam_sudo_token.so: pam_sudo_token.c
	$(CC) -shared -fPIC $(CFLAGS) -o $@ $< $(LDLIBS) -lpam

sudo-token: sudo-token.c
	$(CC) $(CFLAGS) -o $@ $< $(LDLIBS)

install: all
	install -Dm644 pam_sudo_token.so $(DESTDIR)$(PAM_DIR)/pam_sudo_token.so
	install -Dm755 sudo-token        $(DESTDIR)$(PREFIX)/bin/sudo-token
	install -Dm644 sudo-tokens.tmpfiles $(DESTDIR)/usr/lib/tmpfiles.d/sudo-tokens.conf
	@echo "Remember to add 'auth sufficient pam_sudo_token.so' to /etc/pam.d/sudo"

clean:
	rm -f pam_sudo_token.so sudo-token

uninstall:
	rm -f $(DESTDIR)$(PAM_DIR)/pam_sudo_token.so
	rm -f $(DESTDIR)$(PREFIX)/bin/sudo-token
	rm -f $(DESTDIR)/usr/lib/tmpfiles.d/sudo-tokens.conf
	rm -rf /run/sudo-tokens
	@echo "Remember to remove 'auth sufficient pam_sudo_token.so' from /etc/pam.d/sudo"
