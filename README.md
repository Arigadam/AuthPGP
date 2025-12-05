# 📘 **RFC: AuthPGP-S 1.0 — Secure Authorization using OpenPGP with Server-Signed Challenges**

**Category:** Standards Track
**Status:** Proposed
**Author:** Arigadam & ChatGPT
**Version:** 1.0
**Date:** 2025-12-05

---

## 1. Введение

AuthPGP-S — криптографический протокол аутентификации, основанный на взаимной проверке:

* **PGP-ключа пользователя** (User Key)
* **PGP-ключа сервера** (Server Key)
* **Origin-binding** (связка с доменом)
* **Подписанных сервером вызовов (challenge)**

TLS используется только как транспорт (опционально), но не является источником доверия.

AuthPGP-S решает проблемы:

* поддельных сайтов (фишинг),
* MITM-прокси,
* повторных атак (replay),
* компрометации TLS-сертификата.

Протокол подходит для веб-сайтов, API, нативных приложений и даже оффлайновых систем.

---

## 2. Терминология

* **User Device (UD)** — программа клиента (native agent + browser extension).
* **User PGP Key (UK)** — пара ключей пользователя: приватный ключ хранится на УП.
* **Server PGP Key (SK)** — пара ключей сервера, приватный ключ хранится только на сервере.
* **Fingerprint** — SHA-256 отпечаток PGP-ключа.
* **Origin** — домен сайта, например `"https://example.com"`.
* **Challenge** — подписанная сервером структура, которую пользователь должен подписать.
* **Enrollment** — процедура первичного связывания ключей.

---

## 3. Доверенная модель

### Сервер предъявляет:

* Свой PGP-публичный ключ
* Подпись на каждом challenge

### Клиент доверяет серверу *исключительно* по PGP-отпечатку SK, сохранённому при регистрации.

### Сервер доверяет пользователю *исключительно* по PGP-отпечатку UK, сохранённому при регистрации устройства.

### Origin Binding:

UD подписывает challenge только если:

* origin страницы = server_domain в challenge
* серверный fingerprint совпадает

---

## 4. Передача серверного публичного ключа

Сервер обязан предоставить свой публичный ключ несколькими способами:

1. `GET /.well-known/authpgp/serverkey.asc`
2. Через DNS TXT запись:

   ```
   _authpgp.example.com TXT "pgp-fpr=ABCD1234..."
   ```
3. Через HTTPS страницу `/pgp-key`.

UD должен получить и показать fingerprint пользователю при регистрации.

---

## 5. Регистрация устройства (Enrollment)

### 5.1 Сообщение `enroll_challenge`

Формат JSON:

```json
{
  "challenge_type": "enroll",
  "nonce": "base64",
  "timestamp": 1700000000,
  "server_domain": "example.com",
  "server_pgp_fingerprint": "hex",
  "signature_by_server": "pgp_signature"
}
```

### 5.2 Верификация на стороне UD

UD обязан проверить:

1. Подпись сервера корректна (SK).
2. `server_pgp_fingerprint` совпадает с fingerprint ключа, которым подписан challenge.
3. `server_domain == origin`.
4. `timestamp` свежий (`±5 minutes`).

Если проверки не пройдены → challenge отклоняется.

### 5.3 Визуальное подтверждение

UD показывает пользователю:

```
Сайт example.com запрашивает регистрацию.
Fingerprint сервера: ABCD 1234 EF56...

[Разрешить] [Отказать]
```

### 5.4 Подпись клиентом

UD формирует:

```
to_sign = "AuthPGP-S Enroll\0" ||
          nonce || "\0" ||
          timestamp || "\0" ||
          server_domain || "\0" ||
          server_pgp_fingerprint
```

Подписывает своим личным ключом UK → `signature_by_client`.

### 5.5 Ответ сервера

```json
{
  "device_id": "uuid",
  "user_pubkey": "asc",
  "signature_by_client": "pgp_signature"
}
```

Сервер сохраняет:

* `device_id`
* `user_pubkey`
* `server_pgp_fingerprint`
* дата регистрации

---

## 6. Аутентификация (Auth)

### 6.1 Сообщение `auth_challenge`

```json
{
  "challenge_type": "auth",
  "session_id": "uuid",
  "nonce": "base64",
  "timestamp": 1700000240,
  "server_domain": "example.com",
  "server_pgp_fingerprint": "hex",
  "signature_by_server": "pgp_signature"
}
```

### 6.2 Проверка на UD

UD обязан проверить:

1. Корректность подписи сервера.
2. Fingerprint совпадает с сохранённым при регистрации.
3. `origin == server_domain`
4. Челлендж не просрочен.
5. Просить подтверждение у пользователя (опционально).

### 6.3 Подпись клиента

Формируется структурированная строка:

```
to_sign = "AuthPGP-S Auth\0" ||
          session_id || "\0" ||
          nonce || "\0" ||
          timestamp || "\0" ||
          server_domain || "\0" ||
          server_pgp_fingerprint
```

Ответ:

```json
{
  "device_id": "uuid",
  "session_id": "uuid",
  "signature_by_client": "pgp_signature"
}
```

### 6.4 Проверка сервером

Сервер проверяет:

1. Подпись клиента корректна для ключа `user_pubkey`.
2. `session_id` существует и не использован.
3. Челлендж свежий.
4. `server_pgp_fingerprint` в challenge совпадает с текущим SK.

Если всё ок — авторизация успешна.

Сервер помечает `session_id` использованным (no replay).

---

## 7. Безопасность

### 7.1 Защита от MITM

MITM не сможет:

* подделать подпись сервера,
* подменить fingerprint,
* подменить origin.

### 7.2 Защита от фишинга

Сайт-фейк `evil.com` не сможет:

* выдать корректно подписанный challenge,
* совпасть по origin,
* подделать fingerprint сервера.

### 7.3 Replay Protection

Использование:

* `session_id`
* `nonce`
* `timestamp`
* статус used/not_used

Полностью исключает повторную атаку.

### 7.4 Устойчивость к компрометации TLS

TLS используется **только как транспорт**.
Доверие строится вокруг PGP-подписей.

---

## 8. Ротация серверного ключа

Рекомендуемая схема:

1. Сервер создаёт новый SK2.
2. На протяжении 7–30 дней все challenge подписываются **двойной подписью**:

```json
"signature_by_server": {
   "primary": "sig_by_SK1",
   "secondary": "sig_by_SK2"
}
```

3. UD, получив двойную подпись, автоматически обновляет fingerprint сервера.
4. После grace-period сервер отключает старый ключ.

---

## 9. Примеры кодирования

### 9.1 Base64

`nonce` должен быть raw-random 32–256 байт.

### 9.2 PGP-подпись

Используется detached signature (`--detach-sign`).

---

## 10. Возможные расширения

* Подпись «транзакций» (не только логин).
* MFA поверх AuthPGP-S.
* Использование hardware token (YubiKey) для UK.
* API-версия протокола (AuthPGP-S/REST).
* AuthPGP-SSH (аналогично SSH known_hosts + PGP).

---

## 11. История изменений

**1.0** — первый официальный выпуск.
