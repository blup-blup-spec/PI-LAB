# Settings changed on the Pi

| File | Change |
|---|---|
| Postfix `main.cf` | `home_mailbox = Maildir/` |
| Postfix `master.cf` | added `phishscan` filter and `content_filter` on `smtp` (by `install.sh`; backup `master.cf.before-phishlab`) |
| Dovecot `10-mail.conf` | `mail_driver = maildir`, `mail_path = ~/Maildir`, `mail_inbox_path` commented out |
| Roundcube `apache.conf` | uncommented the `Alias /roundcube` line |
| Roundcube `config.inc.php` | sending fix, below (given, not yet confirmed) |

```php
$config['smtp_host'] = 'localhost:25';
$config['smtp_user'] = '';
$config['smtp_pass'] = '';
$config['mail_domain'] = 'firebx.online';
```
