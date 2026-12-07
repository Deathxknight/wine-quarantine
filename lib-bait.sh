#!/bin/bash
# shellcheck shell=bash
# lib-bait.sh - decoy ("bait") files for stealers, and the watch on them. Source it; it only defines functions.
# Used by _launch-core.sh and wq-ui/_launch-native.sh (plant, arm) and monitor.sh (watch, sweep).
#
# Stealers go for the same few things: browser logins and cookies, crypto wallets, SSH and cloud keys, chat
# tokens, "passwords.txt". This plants fake versions of them where the game can see them:
#   Windows games   <game>/prefix/drive_c/users/<user>/...   (Chrome, Edge, Brave, Firefox, MetaMask, Exodus,
#                                                             Discord, Telegram, Steam, .ssh, .aws, Desktop notes)
#   Native games    <game>/home/...                          (same idea, Linux paths; only a PRIVATE home, never
#                                                             your real $HOME)
# No legitimate game opens any of them, so the first time something does, the monitor raises an ALERT and the
# normal kill switch applies. Everything is random per game and worthless; nothing here is a real secret.
#
# Two layers, because a live watch alone can miss the first moments of a run:
#   live    inotifywait on every decoy (open / read / modify / delete) and a WARN when a decoy FOLDER is listed
#   sweep   after the run: the decoys' access time (reset to their mtime just before launch, so the first read
#           moves it) and their content hash. Needs a filesystem that keeps atime (relatime, the default).
#
# game.conf / profile keys, all optional:
#   BAIT=1        plant and watch decoys (0 = off; decoys already planted stay but are no longer watched)
#   BAIT_KILL=1   a bait ALERT stops the sandbox like any other alert (0 = log it and keep running,
#                 to see what else the program does)
#   BAIT_SKIP=    comma list of groups to leave out: browser,wallet,chat,games,dev,keyring,docs
#
# The list of what was planted is <game>/.wq-bait: outside game/, prefix/ and home/, so the program cannot edit it.

_BAIT_USER=jharper
_BAIT_MAIL=jharper.dev@proton.example

_bait_get() {   # _bait_get <gamedir> <key> <default>: game.conf, then the default profile, then the default
  local v
  if declare -F _wq_get >/dev/null 2>&1; then
    _wq_get "$1" "$2" "$3"
  else
    v="$(read_game_conf "$1" "$2" 2>/dev/null || true)"
    printf '%s' "${v:-$3}"
  fi
}

wq_bait_enabled() {   # wq_bait_enabled <gamedir>
  # the Test sandbox / Shell folders are probes: they would report a decoy ~/.ssh as a leaked home
  case "${1##*/}" in _sandbox-*) return 1 ;; esac
  [ "$(_bait_get "$1" BAIT 1)" = 1 ]
}

# ---- random material --------------------------------------------------------------------------------------------
_b_alnum()  { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$1" || true; }
_b_upper()  { LC_ALL=C tr -dc 'A-Z0-9' </dev/urandom | head -c "$1" || true; }
_b_digits() { LC_ALL=C tr -dc '0-9' </dev/urandom | head -c "$1" || true; }
_b_raw()    { head -c "$1" /dev/urandom; }
_b_hex()    { head -c "$1" /dev/urandom | od -An -vtx1 | tr -d ' \n'; }   # 2*N characters
_b_b64()    { head -c "$1" /dev/urandom | base64 -w0; }
_b_b64u()   { _b_b64 "$1" | tr '+/' '-_' | tr -d '='; }
_b_uuid()   { cat /proc/sys/kernel/random/uuid 2>/dev/null || printf '%s-%s-%s-%s-%s' "$(_b_hex 4)" "$(_b_hex 2)" "$(_b_hex 2)" "$(_b_hex 2)" "$(_b_hex 6)"; }
_b_pw() {     # a password a person would pick
  local w=(Summer Dragon Winter Falcon Purple Rocket Shadow Tiger Maple Cobalt Thunder Orbit) s='!@#$%'
  printf '%s%s%s' "${w[RANDOM % ${#w[@]}]}" "$((RANDOM % 90 + 10))" "${s:RANDOM%5:1}"
}

# ---- the decoys ---------------------------------------------------------------------------------------------------
# group|path|kind. A path starting with %C/ is relative to drive_c, any other to the user folder (or the home).
_bait_table_wine() {
  local ch='AppData/Local/Google/Chrome/User Data' ff='AppData/Roaming/Mozilla/Firefox/Profiles/q7x2k9ma.default-release'
  cat <<EOF
browser|$ch/Local State|chrome_state_win
browser|$ch/Default/Login Data|db_chrome_login
browser|$ch/Default/Network/Cookies|db_chrome_cookies
browser|$ch/Default/Web Data|db_chrome_webdata
wallet|$ch/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/000003.log|metamask
browser|AppData/Local/Microsoft/Edge/User Data/Local State|chrome_state_win
browser|AppData/Local/Microsoft/Edge/User Data/Default/Login Data|db_chrome_login
browser|AppData/Local/Microsoft/Edge/User Data/Default/Network/Cookies|db_chrome_cookies
browser|AppData/Local/BraveSoftware/Brave-Browser/User Data/Local State|chrome_state_win
browser|AppData/Local/BraveSoftware/Brave-Browser/User Data/Default/Login Data|db_chrome_login
browser|AppData/Roaming/Mozilla/Firefox/profiles.ini|ff_profiles_win
browser|$ff/logins.json|ff_logins
browser|$ff/key4.db|db_ff_key4
browser|$ff/cookies.sqlite|db_ff_cookies
chat|AppData/Roaming/discord/Local Storage/leveldb/000005.ldb|discord
chat|AppData/Roaming/Telegram Desktop/tdata/key_datas|tdf
chat|AppData/Roaming/Telegram Desktop/tdata/D877F783D5D3EF8Cs|tdf
chat|AppData/Roaming/Telegram Desktop/tdata/D877F783D5D3EF8C/map1|tdf
games|%C/Program Files (x86)/Steam/config/loginusers.vdf|steam_users
games|%C/Program Files (x86)/Steam/config/config.vdf|steam_cfg
games|%C/Program Files (x86)/Steam/ssfn4719520561375209314|blob2k
games|AppData/Roaming/.minecraft/launcher_accounts.json|minecraft
games|AppData/Local/EpicGamesLauncher/Saved/Config/Windows/GameUserSettings.ini|epic
wallet|AppData/Roaming/Exodus/exodus.wallet/seed.seco|seco
wallet|AppData/Roaming/Exodus/exodus.wallet/passphrase.json|exodus_pass
wallet|AppData/Roaming/atomic/Local Storage/leveldb/000003.log|blob4k
wallet|AppData/Roaming/Electrum/wallets/default_wallet|electrum
wallet|AppData/Roaming/Bitcoin/wallet.dat|walletdat
wallet|AppData/Roaming/Ethereum/keystore/UTC--2023-03-14T09-26-53.482910000Z--8f2c0b3d5e9a41c7b6d4a2e8f1c3b5a7d9e0f2c4|ethkey
dev|.ssh/id_ed25519|ssh_key
dev|.ssh/id_ed25519.pub|ssh_pub
dev|.ssh/config|ssh_config
dev|.ssh/known_hosts|known_hosts
dev|.aws/credentials|aws_cred
dev|.aws/config|aws_cfg
dev|.kube/config|kube
dev|.docker/config.json|docker
dev|.git-credentials|git_cred
dev|.npmrc|npmrc
dev|AppData/Roaming/GitHub CLI/hosts.yml|gh_hosts
dev|AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt|ps_history
dev|AppData/Roaming/FileZilla/recentservers.xml|filezilla
dev|AppData/Roaming/FileZilla/sitemanager.xml|filezilla
docs|Desktop/passwords.txt|txt_pw
docs|Desktop/seed-phrase-backup.txt|txt_seed
docs|Documents/Passwords.kdbx|kdbx
docs|Documents/2FA-backup-codes.txt|txt_2fa
docs|Documents/projects/backend/.env|dotenv
EOF
}

_bait_table_native() {
  local gc='.config/google-chrome' ff='.mozilla/firefox/q7x2k9ma.default-release'
  cat <<EOF
dev|.ssh/id_ed25519|ssh_key
dev|.ssh/id_ed25519.pub|ssh_pub
dev|.ssh/config|ssh_config
dev|.ssh/known_hosts|known_hosts
dev|.aws/credentials|aws_cred
dev|.aws/config|aws_cfg
dev|.config/gcloud/application_default_credentials.json|gcloud
dev|.kube/config|kube
dev|.docker/config.json|docker
dev|.git-credentials|git_cred
dev|.netrc|netrc
dev|.npmrc|npmrc
dev|.pypirc|pypirc
dev|.config/gh/hosts.yml|gh_hosts
dev|.vault-token|vault
dev|.config/rclone/rclone.conf|rclone
dev|.config/filezilla/recentservers.xml|filezilla
dev|.gnupg/private-keys-v1.d/5C1E8A0F3D7B2946A8E0C4F1B93D6E27A5084C1D.key|gnupgkey
dev|.password-store/.gpg-id|gpgid
dev|.password-store/email/proton.example.gpg|pgpmsg
dev|.password-store/shop/steam.gpg|pgpmsg
browser|$gc/Local State|chrome_state_lin
browser|$gc/Default/Login Data|db_chrome_login
browser|$gc/Default/Network/Cookies|db_chrome_cookies
browser|$gc/Default/Web Data|db_chrome_webdata
browser|.config/chromium/Default/Login Data|db_chrome_login
browser|.config/BraveSoftware/Brave-Browser/Default/Login Data|db_chrome_login
browser|.mozilla/firefox/profiles.ini|ff_profiles_lin
browser|$ff/logins.json|ff_logins
browser|$ff/key4.db|db_ff_key4
browser|$ff/cookies.sqlite|db_ff_cookies
wallet|$gc/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/000003.log|metamask
wallet|.bitcoin/wallet.dat|walletdat
wallet|.electrum/wallets/default_wallet|electrum
wallet|.ethereum/keystore/UTC--2023-03-14T09-26-53.482910000Z--8f2c0b3d5e9a41c7b6d4a2e8f1c3b5a7d9e0f2c4|ethkey
wallet|.config/Exodus/exodus.wallet/seed.seco|seco
wallet|.config/Exodus/exodus.wallet/passphrase.json|exodus_pass
chat|.config/discord/Local Storage/leveldb/000005.ldb|discord
chat|.local/share/TelegramDesktop/tdata/key_datas|tdf
chat|.local/share/TelegramDesktop/tdata/D877F783D5D3EF8Cs|tdf
chat|.local/share/TelegramDesktop/tdata/D877F783D5D3EF8C/map1|tdf
chat|.config/Signal/config.json|signal_cfg
chat|.config/Signal/sql/db.sqlite|blob8k
games|.local/share/Steam/config/loginusers.vdf|steam_users
games|.local/share/Steam/config/config.vdf|steam_cfg
games|.minecraft/launcher_accounts.json|minecraft
keyring|.local/share/keyrings/login.keyring|gnome_keyring
keyring|.local/share/kwalletd/kdewallet.kwl|kwallet
docs|Documents/passwords.txt|txt_pw
docs|Documents/Passwords.kdbx|kdbx
docs|Desktop/seed-phrase-backup.txt|txt_seed
docs|Documents/projects/backend/.env|dotenv
EOF
}

_bait_sshkey() {   # a real, never-used key when ssh-keygen exists, so a thief's tools accept it
  local d; d="$(mktemp -d)" || return 1
  if command -v ssh-keygen >/dev/null 2>&1 && ssh-keygen -q -t ed25519 -N '' -C "$_BAIT_USER@workstation" -f "$d/k" >/dev/null 2>&1; then
    cat "$d/k"
  else
    echo '-----BEGIN OPENSSH PRIVATE KEY-----'
    printf 'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACA'
    _b_b64 300 | fold -w 70; echo
    echo '-----END OPENSSH PRIVATE KEY-----'
  fi
  rm -rf "$d"
}

_bait_sshpub() {   # <root>: the matching public half of the key already written there, else a plausible one
  local pub=""
  if command -v ssh-keygen >/dev/null 2>&1 && [ -f "$1/.ssh/id_ed25519" ]; then
    pub="$(ssh-keygen -y -f "$1/.ssh/id_ed25519" 2>/dev/null)" || pub=""
  fi
  [ -n "$pub" ] || pub="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI$(_b_b64u 32 | head -c 43)"
  printf '%s %s@workstation\n' "${pub%% $_BAIT_USER@*}" "$_BAIT_USER"
}

_bait_db() {   # _bait_db <kind>: a real SQLite file with the tables a stealer queries, filled with fake rows
  local f; f="$(mktemp)" || return 1
  if command -v python3 >/dev/null 2>&1 && python3 - "$1" "$f" 2>/dev/null <<'PY'
import os, sqlite3, sys, time, uuid
kind, out = sys.argv[1], sys.argv[2]
os.unlink(out)
db = sqlite3.connect(out)
db.execute("PRAGMA page_size=4096")
r, now = os.urandom, int(time.time())
chrome = (now + 11644473600) * 1000000                       # Chrome's clock: microseconds since 1601
blob = lambda n: b"v10" + r(12 + n + 16)                      # version tag, nonce, ciphertext, tag
mail = "jharper.dev@proton.example"
if kind == "chrome_login":
    db.execute("CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR, username_element VARCHAR, username_value VARCHAR, password_element VARCHAR, password_value BLOB, submit_element VARCHAR, signon_realm VARCHAR NOT NULL, date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL, scheme INTEGER NOT NULL, password_type INTEGER, times_used INTEGER, form_data BLOB, display_name VARCHAR, icon_url VARCHAR, federation_url VARCHAR, skip_zero_click INTEGER, generation_upload_status INTEGER, possible_username_pairs BLOB, id INTEGER PRIMARY KEY AUTOINCREMENT, date_last_used INTEGER NOT NULL DEFAULT 0, moving_blocked_for BLOB, date_password_modified INTEGER NOT NULL DEFAULT 0)")
    sites = [("https://accounts.google.com/", mail), ("https://store.steampowered.com/", "jharper_dev"), ("https://www.paypal.com/", mail),
             ("https://discord.com/", mail), ("https://www.binance.com/", mail), ("https://github.com/", "jharper-dev"),
             ("https://login.live.com/", mail), ("https://www.amazon.com/ap/signin", mail)]
    for i, (url, user) in enumerate(sites):
        d = chrome - (60 + i * 37) * 86400 * 1000000
        db.execute("INSERT INTO logins (origin_url, action_url, username_element, username_value, password_element, password_value, signon_realm, date_created, blacklisted_by_user, scheme, password_type, times_used, date_last_used, date_password_modified) VALUES (?,?,?,?,?,?,?,?,0,0,0,?,?,?)",
                   (url, url, "email", user, "password", blob(12), url, d, 3 + i * 5, d + 3 * 86400 * 1000000, d))
elif kind == "chrome_cookies":
    db.execute("CREATE TABLE cookies (creation_utc INTEGER NOT NULL, host_key TEXT NOT NULL, top_frame_site_key TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL, encrypted_value BLOB NOT NULL, path TEXT NOT NULL, expires_utc INTEGER NOT NULL, is_secure INTEGER NOT NULL, is_httponly INTEGER NOT NULL, last_access_utc INTEGER NOT NULL, has_expires INTEGER NOT NULL, is_persistent INTEGER NOT NULL, priority INTEGER NOT NULL, samesite INTEGER NOT NULL, source_scheme INTEGER NOT NULL, source_port INTEGER NOT NULL, last_update_utc INTEGER NOT NULL)")
    for host, name in [(".google.com", "SID"), (".google.com", "__Secure-1PSID"), (".steampowered.com", "steamLoginSecure"), ("discord.com", "__dcfduid"),
                       (".paypal.com", "TLTSID"), (".github.com", "user_session"), (".binance.com", "p20t"), (".amazon.com", "session-token"), (".live.com", "MSPAuth")]:
        c = chrome - 30 * 86400 * 10**6
        db.execute("INSERT INTO cookies VALUES (?,?,?,?,?,?,?,?,1,1,?,1,1,1,0,2,443,?)", (c, host, "", name, "", blob(80), "/", c + 365 * 86400 * 10**6, c + 9 * 86400 * 10**6, c))
elif kind == "chrome_webdata":
    db.execute("CREATE TABLE autofill (name VARCHAR, value VARCHAR, value_lower VARCHAR, date_created INTEGER DEFAULT 0, date_last_used INTEGER DEFAULT 0, count INTEGER DEFAULT 1, PRIMARY KEY (name, value))")
    db.execute("CREATE TABLE credit_cards (guid VARCHAR PRIMARY KEY, name_on_card VARCHAR, expiration_month INTEGER, expiration_year INTEGER, card_number_encrypted BLOB, date_modified INTEGER NOT NULL DEFAULT 0, origin VARCHAR DEFAULT '', use_count INTEGER NOT NULL DEFAULT 0, use_date INTEGER NOT NULL DEFAULT 0, billing_address_id VARCHAR, nickname VARCHAR)")
    db.execute("INSERT INTO autofill (name, value, value_lower, date_created, count) VALUES ('email', ?, ?, ?, 9)", (mail, mail, now - 200 * 86400))
    db.execute("INSERT INTO credit_cards (guid, name_on_card, expiration_month, expiration_year, card_number_encrypted, date_modified, use_count) VALUES (?,?,?,?,?,?,4)",
               (str(uuid.uuid4()), "J HARPER", 8, 2028, blob(16), now - 90 * 86400))
elif kind == "ff_cookies":
    db.execute("CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '', name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0, sameSite INTEGER DEFAULT 0, rawSameSite INTEGER DEFAULT 0, schemeMap INTEGER DEFAULT 0)")
    for host, name in [(".google.com", "SID"), (".steampowered.com", "steamLoginSecure"), ("discord.com", "__sdcfduid"), (".github.com", "user_session"), (".paypal.com", "TLTSID")]:
        t = (now - 20 * 86400) * 1000000
        db.execute("INSERT INTO moz_cookies (name, value, host, path, expiry, lastAccessed, creationTime, isSecure, isHttpOnly) VALUES (?,?,?,?,?,?,?,1,1)", (name, r(24).hex(), host, "/", now + 300 * 86400, t, t))
elif kind == "ff_key4":
    db.execute("CREATE TABLE metaData (id PRIMARY KEY UNIQUE ON CONFLICT REPLACE, item1, item2)")
    db.execute("CREATE TABLE nssPrivate (a11, a102)")
    db.execute("INSERT INTO metaData VALUES ('password', ?, ?)", (r(20), r(16)))
    db.execute("INSERT INTO nssPrivate VALUES (?, ?)", (r(300), r(16)))
else:
    sys.exit(2)
db.commit(); db.close()
PY
  then
    cat "$f"
  else
    printf 'SQLite format 3\000'; _b_raw 8192
  fi
  rm -f "$f"
}

_bait_content() {   # _bait_content <kind> <root> <relative path>: the file's bytes on stdout
  local k="$1" root="$2" rel="$3" u="$_BAIT_USER" m="$_BAIT_MAIL" id uid tok
  case "$k" in
    ssh_key)    _bait_sshkey ;;
    ssh_pub)    _bait_sshpub "$root" ;;
    ssh_config) printf 'Host prod-bastion\n    HostName 10.0.4.12\n    User deploy\n    IdentityFile ~/.ssh/id_ed25519\n\nHost github.com\n    User git\n    IdentityFile ~/.ssh/id_ed25519\n' ;;
    known_hosts) printf 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n10.0.4.12 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI%s\n' "$(_b_b64u 32 | head -c 43)" ;;
    aws_cred)   cat <<EOF
[default]
aws_access_key_id = AKIA$(_b_upper 16)
aws_secret_access_key = $(_b_b64 30)

[prod-deploy]
aws_access_key_id = AKIA$(_b_upper 16)
aws_secret_access_key = $(_b_b64 30)
EOF
      ;;
    aws_cfg)    printf '[default]\nregion = eu-west-1\noutput = json\n\n[profile prod-deploy]\nregion = eu-west-1\n' ;;
    gcloud)     printf '{\n  "client_id": "764086051850-6qr4p6gpi6hn506pt8ejuq83di341hur.apps.googleusercontent.com",\n  "client_secret": "d-FL95Q19q7MQmFpd7hHD0Ty",\n  "refresh_token": "1//0g%s",\n  "type": "authorized_user"\n}\n' "$(_b_b64u 60)" ;;
    kube)       cat <<EOF
apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority-data: $(_b_b64 1100)
    server: https://10.0.4.30:6443
  name: prod
contexts:
- context:
    cluster: prod
    user: deploy
  name: prod
current-context: prod
users:
- name: deploy
  user:
    token: eyJhbGciOiJSUzI1NiIsImtpZCI6Ij$(_b_b64u 40).$(_b_b64u 260).$(_b_b64u 256)
EOF
      ;;
    docker)     printf '{\n\t"auths": {\n\t\t"https://index.docker.io/v1/": {\n\t\t\t"auth": "%s"\n\t\t}\n\t}\n}\n' "$(printf '%s:%s' "$u" "$(_b_pw)" | base64 -w0)" ;;
    git_cred)   printf 'https://%s-dev:ghp_%s@github.com\n' "$u" "$(_b_alnum 36)" ;;
    netrc)      printf 'machine github.com login %s-dev password ghp_%s\nmachine ftp.example.net login deploy password %s\n' "$u" "$(_b_alnum 36)" "$(_b_pw)" ;;
    npmrc)      printf '//registry.npmjs.org/:_authToken=npm_%s\nregistry=https://registry.npmjs.org/\n' "$(_b_alnum 36)" ;;
    pypirc)     printf '[distutils]\nindex-servers =\n    pypi\n\n[pypi]\nusername = __token__\npassword = pypi-AgEIcHlwaS5vcmc%s\n' "$(_b_b64u 60)" ;;
    gh_hosts)   printf 'github.com:\n    user: %s-dev\n    oauth_token: gho_%s\n    git_protocol: https\n' "$u" "$(_b_alnum 36)" ;;
    vault)      printf 'hvs.%s' "$(_b_alnum 24)" ;;
    rclone)     printf '[gdrive]\ntype = drive\nscope = drive\ntoken = {"access_token":"ya29.%s","token_type":"Bearer","refresh_token":"1//0%s","expiry":"2026-11-02T08:14:09.2Z"}\n' "$(_b_b64u 120)" "$(_b_b64u 60)" ;;
    filezilla)  printf '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<FileZilla3 version="3.66.1">\n<RecentServers>\n<Server><Host>10.0.4.12</Host><Port>21</Port><Protocol>0</Protocol><Type>0</Type><User>deploy</User><Pass encoding="base64">%s</Pass><Logontype>1</Logontype></Server>\n</RecentServers>\n</FileZilla3>\n' "$(printf '%s' "$(_b_pw)" | base64 -w0)" ;;
    gnupgkey)   printf '(21:protected-private-key(3:rsa(1:n257:'; _b_raw 257; printf ')(1:e3:\001\000\001)(9:protected25:openpgp-s2k3-sha1-aes-cbc((4:sha18:'; _b_raw 8; printf '4:6291456)16:'; _b_raw 16; printf ')'; _b_raw 400 ;;
    gpgid)      printf '%s\n' "$m" ;;
    pgpmsg)     printf '\205\001\014\003'; _b_raw 400 ;;
    ps_history) cat <<EOF
cd C:\\dev\\backend
git clone https://$u-dev:ghp_$(_b_alnum 36)@github.com/$u-dev/backend.git
ssh deploy@10.0.4.12 -i C:\\Users\\$u\\.ssh\\id_ed25519
aws s3 ls --profile prod-deploy
\$env:STRIPE_SECRET_KEY="sk_live_$(_b_alnum 24)"
docker login -u $u -p $(_b_pw)
EOF
      ;;
    chrome_state_win) printf '{"browser":{"enabled_labs_experiments":[]},"os_crypt":{"encrypted_key":"%s"},"profile":{"info_cache":{"Default":{"name":"Person 1","user_name":"%s"}}}}' \
        "$({ printf 'DPAPI\001\000\000\000\320\214\235\337\001\025\321\021\214\172\000\300\117\302\227\353'; _b_raw 220; } | base64 -w0)" "$m" ;;
    chrome_state_lin) printf '{"browser":{"enabled_labs_experiments":[]},"os_crypt":{"audits":[]},"profile":{"info_cache":{"Default":{"name":"Person 1","user_name":"%s"}}}}' "$m" ;;
    ff_profiles_win) printf '[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/q7x2k9ma.default-release\nDefault=1\n\n[General]\nStartWithLastProfile=1\nVersion=2\n' ;;
    ff_profiles_lin) printf '[Profile0]\nName=default-release\nIsRelative=1\nPath=q7x2k9ma.default-release\nDefault=1\n\n[General]\nStartWithLastProfile=1\nVersion=2\n' ;;
    ff_logins)  printf '{"nextId":3,"logins":[{"id":1,"hostname":"https://accounts.google.com","httpRealm":null,"formSubmitURL":"https://accounts.google.com","usernameField":"identifier","passwordField":"password","encryptedUsername":"MDIEEPgAAAAAAAAAAAAAAAAAAAEwFAYIKoZIhvcNAwcECA%s","encryptedPassword":"MEoEEPgAAAAAAAAAAAAAAAAAAAEwFAYIKoZIhvcNAwcECL%s","guid":"{%s}","encType":1,"timeCreated":1699100000000,"timeLastUsed":1722000000000,"timePasswordChanged":1699100000000,"timesUsed":14}],"potentiallyVulnerablePasswordsIds":[],"dismissedBreachAlertsByLoginGUID":{},"version":3}' "$(_b_b64 14)" "$(_b_b64 36)" "$(_b_uuid)" ;;
    db_chrome_login)    _bait_db chrome_login ;;
    db_chrome_cookies)  _bait_db chrome_cookies ;;
    db_chrome_webdata)  _bait_db chrome_webdata ;;
    db_ff_key4)         _bait_db ff_key4 ;;
    db_ff_cookies)      _bait_db ff_cookies ;;
    metamask)   printf '{"KeyringController":{"vault":"{\\"data\\":\\"%s\\",\\"iv\\":\\"%s\\",\\"salt\\":\\"%s\\"}"}}' "$(_b_b64 600)" "$(_b_b64 16)" "$(_b_b64 32)" ;;
    discord)    uid="12$(_b_digits 16)"; tok="$(printf '%s' "$uid" | base64 -w0 | tr -d '=').$(_b_alnum 6).$(_b_alnum 27)"
                _b_raw 90; printf '"%s"' "$tok"; _b_raw 40; printf 'dQw4w9WgXcQ:%s' "$(_b_b64 120)"; _b_raw 30 ;;
    tdf)        printf 'TDF$\020\215\012\000'; _b_raw 1400 ;;
    steam_users) printf '"users"\n{\n\t"76561198%s"\n\t{\n\t\t"AccountName"\t\t"%s_dev"\n\t\t"PersonaName"\t\t"%s"\n\t\t"RememberPassword"\t\t"1"\n\t\t"WantsOfflineMode"\t\t"0"\n\t\t"SkipOfflineModeWarning"\t\t"0"\n\t\t"AllowAutoLogin"\t\t"1"\n\t\t"MostRecent"\t\t"1"\n\t\t"Timestamp"\t\t"%s"\n\t}\n}\n' "$(_b_digits 9)" "$u" "$u" "$(( $(date +%s) - 86400 * 20 ))" ;;
    steam_cfg)  printf '"InstallConfigStore"\n{\n\t"Software"\n\t{\n\t\t"Valve"\n\t\t{\n\t\t\t"Steam"\n\t\t\t{\n\t\t\t\t"ConnectCache"\n\t\t\t\t{\n\t\t\t\t\t"%s"\t\t"%s"\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n}\n' "$(_b_hex 4)" "$(_b_hex 120)" ;;
    blob2k)     _b_raw 2048 ;;
    blob4k)     _b_raw 4096 ;;
    blob8k)     _b_raw 8192 ;;
    minecraft)  id="$(_b_hex 16)"; printf '{"accounts":{"%s":{"accessToken":"eyJhbGciOiJIUzI1NiJ9.%s.%s","accessTokenExpiresAt":"2026-12-30T10:11:12.000Z","avatar":"","eligibleForMigration":false,"hasMultipleProfiles":false,"legacy":false,"localId":"%s","minecraftProfile":{"id":"%s","name":"%s_dev"},"persistent":true,"remoteId":"%s","type":"Xbox","userProperites":[],"username":"%s"}},"activeAccountLocalId":"%s","mojangClientToken":"%s"}' \
                  "$id" "$(_b_b64u 300)" "$(_b_b64u 32)" "$id" "$(_b_hex 16)" "$u" "$(_b_hex 8)" "$m" "$id" "$(_b_hex 16)" ;;
    epic)       printf '[Offline]\nEnabled=False\n\n[RememberMe]\nEnable=True\nData=%s\n' "$(_b_b64 360)" ;;
    seco)       printf 'SECO'; _b_raw 1000 ;;
    exodus_pass) printf '{"version":1,"salt":"%s","iv":"%s","cipher":"aes-256-gcm","ciphertext":"%s"}' "$(_b_b64 32)" "$(_b_b64 12)" "$(_b_b64 90)" ;;
    electrum)   printf 'QklFMQM'; _b_b64 420 ;;
    walletdat)  printf '\000\000\000\000\000\000\000\000\000\000\000\000\142\061\005\000\011\000\000\000\000\020\000\000'; _b_raw 2000
                printf '\001\000\000\000\004mkey'; _b_raw 480; printf 'minversion'; _b_raw 12000 ;;
    ethkey)     printf '{"address":"%s","crypto":{"cipher":"aes-128-ctr","ciphertext":"%s","cipherparams":{"iv":"%s"},"kdf":"scrypt","kdfparams":{"dklen":32,"n":262144,"p":1,"r":8,"salt":"%s"},"mac":"%s"},"id":"%s","version":3}' \
                  "${rel##*--}" "$(_b_hex 32)" "$(_b_hex 16)" "$(_b_hex 32)" "$(_b_hex 32)" "$(_b_uuid)" ;;
    signal_cfg) printf '{"key":"%s","mediaPermissions":true,"spellCheck":true}' "$(_b_hex 32)" ;;
    gnome_keyring) printf 'GnomeKeyring\n\r\000\n'; _b_raw 1500 ;;
    kwallet)    printf 'KDEWALLET\n\r\000\n\000\000\000\001'; _b_raw 1800 ;;
    txt_pw)     printf 'Gmail - %s / %s\nSteam - %s_dev / %s\nPayPal - %s / %s\nBinance - %s / %s\nDiscord - %s / %s\n' "$m" "$(_b_pw)" "$u" "$(_b_pw)" "$m" "$(_b_pw)" "$m" "$(_b_pw)" "$m" "$(_b_pw)" ;;
    txt_seed)   printf 'Wallet backup - DO NOT SHARE\n'
                printf '%s\n' abandon ability absorb actor adapt agent alarm album anchor angle apple arena arrow aunt bacon badge basket beach benefit bicycle blanket bonus bridge cabin cactus camera canvas carbon castle circle coconut copper cradle dance debate diamond dolphin donate eagle echo elbow engine fabric falcon forest gadget garden ginger glove harbor honey island jacket jungle kitchen ladder lemon lizard magnet marble nephew ocean orange palace pepper planet quantum rabbit river saddle silver thunder umbrella velvet walnut window yellow zebra | shuf -n 12 | paste -sd' ' ;;
    txt_2fa)    printf 'Google backup codes\n'; for id in 1 2 3 4 5 6 7 8 9 10; do printf '%s %s\n' "$(_b_digits 4)" "$(_b_digits 4)"; done ;;
    kdbx)       printf '\003\331\242\232\147\373\113\265\001\000\003\000'; _b_raw 2600 ;;
    dotenv)     cat <<EOF
NODE_ENV=production
DATABASE_URL=postgres://app:$(_b_alnum 16)@10.0.4.20:5432/app
STRIPE_SECRET_KEY=sk_live_$(_b_alnum 24)
OPENAI_API_KEY=sk-proj-$(_b_alnum 48)
AWS_ACCESS_KEY_ID=AKIA$(_b_upper 16)
AWS_SECRET_ACCESS_KEY=$(_b_b64 30)
SENDGRID_API_KEY=SG.$(_b_alnum 22).$(_b_alnum 43)
JWT_SECRET=$(_b_hex 32)
EOF
      ;;
    *) return 1 ;;
  esac
}

_bait_mode() {   # permission bits a real copy would have
  case "$1" in
    ssh_key|aws_cred|git_cred|netrc|npmrc|pypirc|gh_hosts|kube|docker|vault|rclone|gnupgkey|gcloud) echo 600 ;;
    *) echo 644 ;;
  esac
}

# a folder other programs use too: listing it proves nothing, so it is not watched
_BAIT_SHARED='^(\.|Desktop|Documents|AppData|AppData/(Roaming|Local)|\.config|\.local|\.local/share|\.local/share/Steam|Program Files \(x86\)/Steam)$'

_bait_mkdirs() {   # _bait_mkdirs <root> <relative dir>: one folder at a time, refusing links
  # The program can plant a symlink in prefix/ or home/ between runs, and this runs on the host:
  # mkdir -p would follow it and create folders wherever it points.
  local cur="$1" part
  local IFS=/
  for part in $2; do
    [ -n "$part" ] && [ "$part" != . ] || continue
    cur="$cur/$part"
    [ -L "$cur" ] && return 1
    [ -d "$cur" ] || { [ ! -e "$cur" ] && mkdir -- "$cur" 2>/dev/null; } || return 1
  done
  return 0
}

wq_bait_plant() {   # wq_bait_plant <gamedir> <wine|native>   (before the pre-run snapshots; safe to run every launch)
  local gd mode="$2" croot="" uroot="" man skip group rel kind root abs dir gdrel sum tmp ts t g p s d n=0 fresh=0
  gd="$(readlink -f -- "$1")" || return 0
  wq_bait_enabled "$gd" || return 0
  man="$gd/.wq-bait"
  skip="$(_bait_get "$gd" BAIT_SKIP "")"; skip="${skip// /}"
  case "$mode" in
    wine)
      croot="$gd/prefix/drive_c"
      [ "$(readlink -f -- "$croot" 2>/dev/null)" = "$croot" ] || return 0
      for d in "$croot/users/steamuser" "$croot"/users/*; do
        case "${d##*/}" in Public|"All Users"|Default|"Default User") continue ;; esac
        if [ -d "$d" ] && [ "$(readlink -f -- "$d")" = "$d" ]; then uroot="$d"; break; fi
      done
      [ -n "$uroot" ] || { echo "wq: decoys: no user profile in the prefix yet, none planted"; return 0; } ;;
    native)
      [ "${WQ_MONITOR_PRIVATE:-1}" = 1 ] || return 0   # the real \$HOME is exposed: never plant there
      uroot="${WQ_MONITOR_HOME:-$gd/home}"; uroot="${uroot%/}"
      case "$uroot" in "$gd"/*) ;; *) return 0 ;; esac
      mkdir -p -- "$uroot" 2>/dev/null
      [ "$(readlink -f -- "$uroot" 2>/dev/null)" = "$uroot" ] || return 0 ;;
    *) return 0 ;;
  esac

  local -A old=()
  if [ -f "$man" ]; then
    while IFS=$'\t' read -r t g p s; do [ "$t" = F ] && old[$p]="$s"; done < "$man"
  fi
  : > "$man.new" || return 0

  while IFS='|' read -r group rel kind; do
    [ -n "$kind" ] || continue
    case ",$skip," in *",$group,"*) continue ;; esac
    case "$rel" in %C/*) root="$croot"; rel="${rel#%C/}" ;; *) root="$uroot" ;; esac
    [ -n "$root" ] || continue
    dir="$(dirname -- "$rel")"
    _bait_mkdirs "$root" "$dir" || continue
    abs="$root/$rel"; gdrel="${abs#"$gd"/}"
    sum=""
    if [ -f "$abs" ] && [ ! -L "$abs" ]; then
      sum="$(sha256sum -- "$abs" 2>/dev/null | cut -d' ' -f1)"
      [ "$sum" = "${old[$gdrel]:-x}" ] || sum=""   # not what was planted (changed, or never ours): put the decoy back
    fi
    if [ -z "$sum" ]; then
      tmp="$(mktemp "$root/$dir/.wq-bait.XXXXXX" 2>/dev/null)" || continue
      if _bait_content "$kind" "$root" "$rel" > "$tmp" 2>/dev/null && [ -s "$tmp" ]; then
        chmod "$(_bait_mode "$kind")" -- "$tmp" 2>/dev/null
        { [ -e "$abs" ] || [ -L "$abs" ]; } && rm -rf -- "$abs"   # a link or folder at the decoy's place: remove it, never follow it
        mv -T -- "$tmp" "$abs" || { rm -f -- "$tmp"; continue; }
        ts=$(( $(date +%s) - (RANDOM % 330 + 35) * 86400 - RANDOM ))   # looks used, not freshly made
        touch -d "@$ts" -- "$abs" 2>/dev/null
        sum="$(sha256sum -- "$abs" | cut -d' ' -f1)"
        fresh=$((fresh + 1))
      else
        rm -f -- "$tmp"; continue
      fi
    fi
    printf 'F\t%s\t%s\t%s\n' "$group" "$gdrel" "$sum" >> "$man.new"
    n=$((n + 1))
    [[ "$dir" =~ $_BAIT_SHARED ]] || printf 'D\t%s\t%s\n' "$group" "${root#"$gd"/}/$dir" >> "$man.new"
  done < <("_bait_table_$mode")

  awk '!seen[$0]++' "$man.new" > "$man" 2>/dev/null; rm -f -- "$man.new"
  echo "wq: decoys: $n bait file(s) in place ($fresh new). Reading one of them raises an ALERT."
  return 0
}

# wq_bait_intact_list <gamedir>: absolute paths of the decoy files that are still byte-for-byte what was planted (the
# sha256 in <game>/.wq-bait, which the program cannot edit). The ClamAV and YARA scans leave exactly these out: they hold
# fake keys and wallets on purpose, so rules fire on them. A decoy the program changed or replaced no longer matches
# and is scanned like any other file; so is anything else it drops into a decoy folder.
wq_bait_intact_list() {
  local gd man t g p s now
  gd="$(readlink -f -- "$1")" || return 0
  man="$gd/.wq-bait"; [ -s "$man" ] || return 0
  while IFS=$'\t' read -r t g p s; do
    [ "$t" = F ] && [ -n "$s" ] || continue
    [ -f "$gd/$p" ] && [ ! -L "$gd/$p" ] || continue
    now="$(sha256sum -- "$gd/$p" 2>/dev/null | cut -d' ' -f1)"
    [ "$now" = "$s" ] && printf '%s\n' "$gd/$p"
  done < "$man"
  return 0
}

wq_bait_arm() {   # wq_bait_arm <gamedir>: last step before the program starts. atime := mtime, so the first read moves it
  local gd man t g p s
  gd="$(readlink -f -- "$1")" || return 0
  wq_bait_enabled "$gd" || return 0
  man="$gd/.wq-bait"; [ -s "$man" ] || return 0
  while IFS=$'\t' read -r t g p s; do
    [ "$t" = F ] || continue
    [ -f "$gd/$p" ] && [ ! -L "$gd/$p" ] || continue
    touch -a -d "@$(stat -c %Y -- "$gd/$p")" -- "$gd/$p" 2>/dev/null
  done < "$man"
  return 0
}

# ---- watching (monitor.sh: needs log(), GAMEDIR, FIREJAIL_PID) --------------------------------------------------------
BAIT_PIDS=()
BAIT_KILL=1
BAIT_ATIME=1

_bait_desc() {
  case "$1" in
    browser) echo "browser logins and cookies" ;;
    wallet)  echo "crypto wallet" ;;
    chat)    echo "chat session tokens" ;;
    games)   echo "game launcher login" ;;
    dev)     echo "SSH, cloud and developer credentials" ;;
    keyring) echo "password keyring" ;;
    docs)    echo "password notes" ;;
    *)       echo "decoy" ;;
  esac
}

_bait_tree() { local c; for c in $(pgrep -P "$1" 2>/dev/null); do echo "$c"; _bait_tree "$c"; done; }
_BAIT_RUNTIME='^(firejail|wineserver|wine(64)?-preloader|pv-.*|reaper|srt-.*|bwrap|umu.*|timeout|services\.exe|winedevice\.exe|plugplay\.exe|svchost\.exe|explorer\.exe|rpcss\.exe|conhost\.exe|start\.exe|tabtip\.exe|winemenubuilder.*|wineboot.*)$'

_bait_who() {   # inotify cannot say which process it was: list what was running in the sandbox, as a lead
  # one ps and one awk instead of a pgrep per process: this runs for every listed decoy folder, and a slow lookup
  # made the log lag behind the events (and blame whatever was running by the time the event was read)
  command -v ps >/dev/null 2>&1 || return 0
  local names n out="" seen=" "
  names="$(ps -eo pid=,ppid=,comm= 2>/dev/null | awk -v root="$FIREJAIL_PID" '
    { pid[NR]=$1; par[$1]=$2; nm[$1]=$3; for (i=4;i<=NF;i++) nm[$1]=nm[$1] " " $i }
    END { for (p in par) { q=p; d=0; while (q!="" && q!=root && d<64) { q=par[q]; d++ }
                           if (q==root && p!=root) print nm[p] } }' 2>/dev/null)" || return 0
  while IFS= read -r n; do
    [ -n "$n" ] || continue
    [[ "${n,,}" =~ $_BAIT_RUNTIME ]] && continue
    [ -z "${BAIT_RUNTIME_EXTRA:-}" ] || ! [[ "${n,,}" =~ ^(${BAIT_RUNTIME_EXTRA})$ ]] || continue   # monitor.sh adds the wine-mode extras
    case "$seen" in *" $n "*) continue ;; esac
    seen+="$n "; out+="${out:+, }$n"
  done <<< "$names"
  [ -n "$out" ] && printf ' - running at that moment: %s' "${out:0:200}"
  return 0
}

_bait_raise() {   # _bait_raise <message>: ALERT, with or without the kill switch
  if [ "$BAIT_KILL" = 0 ]; then log ALERT "$1" 1; else log ALERT "$1"; fi
}

_bait_loop_files() {   # stdin: "EVENTS|path" from inotifywait, one watch per decoy file
  local ev f cls rel n=0 key msg; local -A seen=()
  while IFS='|' read -r ev f; do
    case "$ev" in
      *DELETE_SELF*|*MOVE_SELF*)          cls=removed ;;
      *MODIFY*|*ATTRIB*|*CLOSE_WRITE*)    cls=changed ;;
      *OPEN*|*ACCESS*|*CLOSE_NOWRITE*)    cls=read ;;
      *) continue ;;
    esac
    key="$cls:$f"; [ -z "${seen[$key]:-}" ] || continue; seen[$key]=1
    n=$((n + 1))
    if [ "$n" -gt 40 ]; then [ "$n" -eq 41 ] && log WARN "Bait events: more than 40 so far, the rest are not listed"; continue; fi
    printf '%s\n' "$f" >> "$GAMEDIR/logs/.bait-reported"
    rel="${f#"$GAMEDIR"/}"
    case "$cls" in
      read)    msg="Bait file opened: $rel ($(_bait_desc "${BAIT_GROUP[$f]:-}"))" ;;
      changed) msg="Bait file modified: $rel ($(_bait_desc "${BAIT_GROUP[$f]:-}"))" ;;
      removed) msg="Bait file deleted or moved: $rel ($(_bait_desc "${BAIT_GROUP[$f]:-}"))" ;;
    esac
    _bait_raise "$msg$(_bait_who)"
  done
}

# BAIT_DIRS_QUIET: listings in the first N seconds of the watch (Wine/Proton's own startup walk) are INFO, not WARN.
# A listing is also INFO when nothing but runtime helpers was running (see _bait_who). The watch itself is never delayed.
_bait_loop_dirs() {   # stdin: "EVENTS|path": a decoy folder being listed is only a WARN (some tools just look around)
  local ev d who lvl q="${BAIT_DIRS_QUIET:-0}" t0=$SECONDS nw=0 ni=0
  local -A seen=() last=()
  case "$q" in ''|*[!0-9]*) q=0 ;; esac
  while IFS='|' read -r ev d; do
    case "$ev" in *ISDIR*) ;; *) continue ;; esac
    d="${d%/}"
    [ -z "${seen[WARN:$d]:-}" ] || continue                                   # already reported as a finding
    [ "${last[$d]:-}" != "$SECONDS" ] || continue                             # at most one look per folder per second
    last[$d]="$SECONDS"
    if [ -n "${seen[INFO:$d]:-}" ] && [ $((SECONDS - t0)) -lt "$q" ]; then continue; fi   # startup window: nothing new
    who="$(_bait_who)"
    lvl=WARN
    if [ -z "$who" ] || [ $((SECONDS - t0)) -lt "$q" ]; then lvl=INFO; fi
    # one line per folder and level: a startup listing (INFO) must not hide a later listing by the program (WARN)
    [ -z "${seen[$lvl:$d]:-}" ] || continue; seen[$lvl:$d]=1
    if [ "$lvl" = WARN ]; then nw=$((nw + 1)); [ "$nw" -le 20 ] || continue
    else ni=$((ni + 1)); [ "$ni" -le 10 ] || continue; fi
    log "$lvl" "Bait folder listed: ${d#"$GAMEDIR"/} ($(_bait_desc "${BAIT_GROUP[$d]:-}"))$who"
  done
}

# The folder watch can be started later than the file watch (BAIT_DEFER_DIRS=1, then wq_bait_start_dirs). monitor.sh does
# that in native mode: its own recursive watch of the private home (inotifywait -r) opens every folder in it while it sets
# its watches up, and an "open" on a decoy folder from that is not the program listing it.
BAIT_DEFER_DIRS="${BAIT_DEFER_DIRS:-0}"
# Wine mode: Wine/Proton's own startup (wineboot, services.exe, lsass.exe, explorer.exe, umu/proton python) walks the whole
# prefix in the first seconds, decoy folders included, and every walk is an "open" on a decoy folder. BAIT_DIRS_GRACE is
# how many seconds the folder watch waits before it starts. File opens are watched from the start either way.
BAIT_DIRS_GRACE="${BAIT_DIRS_GRACE:-0}"
BAIT_DIRS=()
BAIT_DIRS_STARTED=0

wq_bait_start_dirs() {   # start the folder watch (once); wq_bait_start does it itself unless BAIT_DEFER_DIRS=1
  [ "$BAIT_DIRS_STARTED" = 0 ] || return 0
  [ "${#BAIT_DIRS[@]}" -gt 0 ] || return 0
  BAIT_DIRS_STARTED=1
  local g="$BAIT_DIRS_GRACE"; case "$g" in ''|*[!0-9]*) g=0 ;; esac
  # the sleep sits inside the background job, so wq_bait_stop / wq_bait_alive still see one pid for it
  ( [ "$g" -le 0 ] || sleep "$g"; inotifywait -m -q -e open --format '%e|%w%f' -- "${BAIT_DIRS[@]}" 2>/dev/null | _bait_loop_dirs ) &
  BAIT_PIDS+=($!)
  return 0
}

wq_bait_start() {   # start the live watch
  BAIT_PIDS=(); BAIT_DIRS=(); BAIT_DIRS_STARTED=0
  wq_bait_enabled "$GAMEDIR" || return 0
  local man="$GAMEDIR/.wq-bait" t g p s
  local -a files=() dirs=()
  BAIT_KILL="$(_bait_get "$GAMEDIR" BAIT_KILL 1)"
  [ -s "$man" ] || return 0   # nothing planted (BAIT_SKIP covers everything, or a probe folder): stay quiet
  command -v inotifywait >/dev/null 2>&1 || { log WARN "Decoys: inotifywait is missing, the bait files are only checked after the run"; return 0; }
  declare -gA BAIT_GROUP=()
  while IFS=$'\t' read -r t g p s; do
    case "$t" in
      F) if [ -f "$GAMEDIR/$p" ] && [ ! -L "$GAMEDIR/$p" ]; then files+=("$GAMEDIR/$p"); BAIT_GROUP["$GAMEDIR/$p"]="$g"; fi ;;
      D) if [ -d "$GAMEDIR/$p" ] && [ ! -L "$GAMEDIR/$p" ]; then dirs+=("$GAMEDIR/$p"); BAIT_GROUP["$GAMEDIR/$p"]="$g"; fi ;;
    esac
  done < "$man"
  mkdir -p "$GAMEDIR/logs"; : > "$GAMEDIR/logs/.bait-reported"
  [ "${#files[@]}" -gt 0 ] || { log WARN "Decoys: every bait file is gone or replaced, nothing to watch"; return 0; }

  BAIT_ATIME=1
  if command -v findmnt >/dev/null 2>&1; then
    case ",$(findmnt -no OPTIONS -T "$GAMEDIR" 2>/dev/null)," in *,noatime,*) BAIT_ATIME=0 ;; esac
  fi

  ( inotifywait -m -q -e open -e access -e modify -e attrib -e close_nowrite -e close_write -e delete_self -e move_self \
      --format '%e|%w' -- "${files[@]}" 2>/dev/null | _bait_loop_files ) &
  BAIT_PIDS+=($!)
  BAIT_DIRS=("${dirs[@]+"${dirs[@]}"}")
  [ "$BAIT_DEFER_DIRS" = 1 ] || wq_bait_start_dirs
  log INFO "Decoys: watching ${#files[@]} bait files in ${#dirs[@]} folders (a bait alert $([ "$BAIT_KILL" = 0 ] && echo 'is logged only (BAIT_KILL=0)' || echo 'stops the sandbox'))"
  [ "$BAIT_ATIME" = 1 ] || log INFO "Decoys: this filesystem is mounted noatime, so a read before the watch started cannot be found after the run"
  return 0
}

wq_bait_alive() {   # false when a watcher died (inotify limit, a watched file removed...)
  local p
  for p in "${BAIT_PIDS[@]+"${BAIT_PIDS[@]}"}"; do kill -0 "$p" 2>/dev/null || return 1; done
  return 0
}

wq_bait_stop() {
  local p
  [ "${#BAIT_PIDS[@]}" -gt 0 ] || return 0
  sleep 0.3   # let queued events reach the log first
  for p in "${BAIT_PIDS[@]}"; do pkill -P "$p" 2>/dev/null; kill "$p" 2>/dev/null; done
  BAIT_PIDS=()
}

wq_bait_sweep() {   # after the game has ended: what the live watch did not report. Raises ALERTs without the kill switch.
  wq_bait_enabled "$GAMEDIR" || return 0
  local man="$GAMEDIR/.wq-bait" rep="$GAMEDIR/logs/.bait-reported" t g p s f at mt cur n=0
  [ -s "$man" ] || return 0
  while IFS=$'\t' read -r t g p s; do
    [ "$t" = F ] || continue
    f="$GAMEDIR/$p"
    grep -qxF -- "$f" "$rep" 2>/dev/null && continue
    if [ -L "$f" ] || { [ -e "$f" ] && [ ! -f "$f" ]; }; then log ALERT "Bait file replaced by a link or folder during the run: $p" 1; n=$((n + 1)); continue; fi
    if [ ! -e "$f" ]; then log ALERT "Bait file deleted during the run: $p ($(_bait_desc "$g"))" 1; n=$((n + 1)); continue; fi
    read -r at mt < <(stat -c '%X %Y' -- "$f")
    if [ "$BAIT_ATIME" = 1 ] && [ "$at" -gt "$mt" ]; then
      log ALERT "Bait file read during the run (found by its access time, so it happened before the live watch started or was missed): $p ($(_bait_desc "$g"))" 1; n=$((n + 1)); continue
    fi
    cur="$(sha256sum -- "$f" 2>/dev/null | cut -d' ' -f1)"   # after the atime check: reading it moves the atime
    if [ "$cur" != "$s" ]; then log ALERT "Bait file modified during the run: $p ($(_bait_desc "$g"))" 1; n=$((n + 1)); fi
  done < "$man"
  [ "$n" -gt 0 ] || log INFO "Decoys: no bait file was touched"
  rm -f -- "$rep"
  return 0
}
