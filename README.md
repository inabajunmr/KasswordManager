# KasswordManager

A Chrome extension for managing test accounts with non-sensitive credentials. **Never use it with real accounts.** Passwords and TOTP secrets are stored in plaintext. All passkeys share a publicly known, hardcoded private key.

## Install

Enable **Developer mode** at `chrome://extensions`, choose **Load unpacked**, and select this directory. Configure **Allowed sites** in the popup, grant site access, and reload the page.

Accounts are scoped to the exact origin, including scheme and port.

## Passkeys with 1Password

The prompt order depends on which extension loads first. On an allowed test site, look for **Save passkey** in the upper-right corner. If 1Password prompts first, select its [security key button](https://support.1password.com/save-use-passkeys/#get-help) to continue to KasswordManager. Unsupported requests go to the existing provider. **Cancel** in KasswordManager ends the request.

## Test

```sh
python3 -m http.server 8000 --bind 127.0.0.1 --directory tests
```

Allow `http://127.0.0.1:8000` in the extension and open it.

To test both extension load orders without installing another password manager, run `node --test tests/webauthn-page.test.mjs`.

[MIT License](LICENSE).
