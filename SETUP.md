# Setup, start to finish

Every step actually run to build this, in order, on a Raspberry Pi running Debian
(`aarch64`). Not a quickstart; this is the real build log, condensed.

Ports used by the end of this: **25** Postfix/SMTP, **143** Dovecot/IMAP, **80**
Apache/Roundcube, **8025** the mail receiver (loopback only), **8088** the PhishLab
dashboard.

## 0. Check the machine

```bash
uname -m        # aarch64 on a Pi - matters later for any payload/binary you build for it
free -h         # 1.8 GiB total here
df -h /         # leave headroom; the analyzer and quarantine both write to disk
```

## 1. Postfix (receives and queues mail)

```bash
echo "postfix postfix/mailname string firebx.online" | sudo debconf-set-selections
echo "postfix postfix/main_mailer_type string 'Internet Site'" | sudo debconf-set-selections
sudo DEBIAN_FRONTEND=noninteractive apt install -y postfix
```

Check it took:
```bash
systemctl status postfix --no-pager
sudo ss -tlnp | grep :25        # want 0.0.0.0:25, not just a loopback bind
```

## 2. Mailbox user

```bash
sudo adduser --gecos "" analyst
sudo postconf -e "home_mailbox = Maildir/"
sudo systemctl restart postfix
```

Test delivery before moving on:
```bash
printf "Subject: hello\n\nthis is a test\n" | sendmail analyst@firebx.online
sudo ls /home/analyst/Maildir/new
```

## 3. Dovecot (IMAP, so something can read the mailbox)

```bash
sudo apt install -y dovecot-imapd
```

Two settings need fixing on Dovecot 2.4 (newer config keys than most guides assume):

```bash
sudo sed -i 's|^mail_driver = mbox|mail_driver = maildir|; s|^mail_path = %{home}/mail|mail_path = ~/Maildir|' /etc/dovecot/conf.d/10-mail.conf
sudo sed -i 's|^mail_inbox_path = /var/mail/%{user}|#mail_inbox_path = /var/mail/%{user}|' /etc/dovecot/conf.d/10-mail.conf
sudo systemctl restart dovecot
```

Confirm:
```bash
sudo doveadm fetch -u analyst 'hdr.subject' mailbox INBOX all
```
Should print `hdr.subject: hello`.

## 4. Apache and Roundcube (webmail)

```bash
sudo apt install -y apache2 roundcube roundcube-sqlite3
```

The Roundcube package ships with its Apache alias commented out, which gives a 404 on
first try:
```bash
grep -nE "Alias|Directory" /etc/roundcube/apache.conf
sudo sed -i '3s|^#||' /etc/roundcube/apache.conf
sudo apache2ctl configtest
sudo systemctl reload apache2
```

Log in at `http://<pi-ip>/roundcube/` as `analyst`.

To let Roundcube actually send mail (it defaults to port 587, which nothing is
listening on here):
```bash
sudo cp /etc/roundcube/config.inc.php /etc/roundcube/config.inc.php.bak
printf "\n\$config['smtp_host'] = 'localhost:25';\n\$config['smtp_user'] = '';\n\$config['smtp_pass'] = '';\n\$config['mail_domain'] = 'firebx.online';\n" | sudo tee -a /etc/roundcube/config.inc.php
sudo php -l /etc/roundcube/config.inc.php
```
Then in Roundcube: **Settings → Identities**, set the address to
`analyst@firebx.online`. This only fixes sending inside the Pi; replying out to Gmail
is a separate, unsolved problem (home-server mail to Gmail is likely to be rejected).

## 5. Getting Gmail's mail onto the Pi

The Pi has no public IP, so Gmail can't deliver to it directly. The path used here is
Cloudflare Email Routing catching the mail, a Worker forwarding it, and a tiny HTTP
receiver on the Pi handing it to Postfix.

**A. Domain and email records** (Cloudflare dashboard): add `firebx.online` to
Cloudflare, switch its nameservers, then **Email Routing → Activate** (adds MX, SPF,
DKIM automatically).

**B. Tunnel**, run on the Pi:
```bash
curl -L -o cloudflared.deb https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-arm64.deb
sudo dpkg -i cloudflared.deb
cloudflared tunnel login       # opens a link - authorize on a machine with a browser
cloudflared tunnel create mail-pi
cloudflared tunnel route dns mail-pi mail-in.firebx.online
```

**C. Tunnel config**, `~/.cloudflared/config.yml` (real one in `cloudflare/config.example.yml`
in this repo, fill in your own tunnel ID):
```yaml
tunnel: <TUNNEL_ID>
credentials-file: /home/zia/.cloudflared/<TUNNEL_ID>.json
ingress:
  - hostname: mail-in.firebx.online
    service: http://127.0.0.1:8025
  - service: http_status:404
```

**D. The receiver**, `receiver/receiver.py` in this repo, deployed to `~/receiver.py`
on the Pi. It listens on `127.0.0.1:8025` only, checks an HMAC secret against
`~/receiver.secret`, and hands the mail to Postfix on port 25:
```bash
openssl rand -hex 32 > ~/receiver.secret
chmod 600 ~/receiver.secret
```

**E. The Worker**, `cloudflare/worker.js` in this repo, pasted into a new Worker in
**Workers & Pages**. Add a `SECRET` variable (marked Secret) with the same value as
`~/receiver.secret`.

**F. Routing rule**, Cloudflare **Email Routing → Routing rules**: `analyst` @
`firebx.online` → **Send to a Worker** → that Worker. Leave catch-all off.

**G. Make it permanent on the Pi:**
```bash
sudo cp receiver/mail-receiver.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now mail-receiver
sudo cloudflared --config /home/zia/.cloudflared/config.yml service install
sudo systemctl enable --now cloudflared
```

Test the chain before trusting it: `curl -i -X POST https://mail-in.firebx.online/mail -d test`
should come back `403 forbidden` - that means it reached the receiver and was
correctly refused for carrying no key. Then send a real mail from Gmail and check it
lands in Roundcube.

## 6. The analyzer (PhishLab)

```bash
scp -r analyzer zia@<pi-ip>:~/analyzer
```
On the Pi: `sudo bash ~/analyzer/install.sh`

This installs the scanner to `/opt/phishlab`, creates a `phishlab` system user, starts
the dashboard as a service on port 8088, and wires Postfix's `master.cf` to pipe every
mail through `scan_filter.py` before delivery (see the README for what that filter
actually does). It also generates the dashboard password the first time it runs:
```bash
sudo cat /etc/phishlab/dash.pass
```

## 7. Everything else

Suricata, LimaCharlie's sensor, fail2ban, and the Wazuh agent were installed with their
distro packages / vendor install scripts, not anything custom in this repo. See the
README for what each one watches and the rules running on them.

## Where things ended up

| Thing | Location |
|---|---|
| Postfix settings | `/etc/postfix/main.cf`, `master.cf` |
| Dovecot mail settings | `/etc/dovecot/conf.d/10-mail.conf` |
| Roundcube settings | `/etc/roundcube/config.inc.php` |
| Mail files | `/home/analyst/Maildir/` |
| Tunnel files | `/home/zia/.cloudflared/` |
| Receiver and its key | `/home/zia/receiver.py`, `/home/zia/receiver.secret` |
| Scanner | `/opt/phishlab/` |
| Scan results, quarantine | `/var/lib/phishlab/` |
| Dashboard password | `/etc/phishlab/dash.pass` |
