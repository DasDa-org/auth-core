<?php
declare(strict_types=1);

/**
 * Zwei-Faktor-Anmeldung per TOTP (RFC 6238, SHA-1, 6 Stellen, 30 s) mit Wiederherstellungscodes.
 * Das Geheimnis wird verschlüsselt (sodium secretbox) im Benutzerdatensatz gespeichert; der Schlüssel liegt in storage/auth/totp-key.bin (0600).
 */
const TOTP_STEP = 30;
const TOTP_DIGITS = 6;
const TOTP_RECOVERY_COUNT = 8;

function totpBase32Encode(string $bin): string
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    foreach (str_split($bin) as $c) {
        $bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT);
    }
    $out = '';
    foreach (str_split($bits, 5) as $chunk) {
        $out .= $alphabet[bindec(str_pad($chunk, 5, '0'))];
    }

    return $out;
}

function totpBase32Decode(string $text): string
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $text = strtoupper(preg_replace('/[^A-Za-z2-7]/', '', $text) ?? '');
    $bits = '';
    foreach (str_split($text) as $c) {
        $bits .= str_pad(decbin((int) strpos($alphabet, $c)), 5, '0', STR_PAD_LEFT);
    }
    $out = '';
    foreach (str_split($bits, 8) as $byte) {
        if (strlen($byte) === 8) {
            $out .= chr(bindec($byte));
        }
    }

    return $out;
}

function totpGenerateSecret(): string
{
    return totpBase32Encode(random_bytes(20));
}

/** Code für einen Zeitschritt berechnen. */
function totpCodeAt(string $secretBase32, int $step): string
{
    $key = totpBase32Decode($secretBase32);
    $hash = hash_hmac('sha1', pack('N2', $step >> 32, $step & 0xFFFFFFFF), $key, true);
    $offset = ord($hash[19]) & 0x0F;
    $value = ((ord($hash[$offset]) & 0x7F) << 24) | (ord($hash[$offset + 1]) << 16) | (ord($hash[$offset + 2]) << 8) | ord($hash[$offset + 3]);

    return str_pad((string) ($value % (10 ** TOTP_DIGITS)), TOTP_DIGITS, '0', STR_PAD_LEFT);
}

/**
 * Prüft einen Code (Toleranz ±1 Zeitschritt). Liefert den passenden Zeitschritt oder null.
 * $lastStep: zuletzt akzeptierter Schritt, gleiche oder ältere werden abgelehnt (keine Wiederverwendung).
 */
function totpVerify(string $secretBase32, string $code, int $lastStep = 0, ?int $now = null): ?int
{
    $code = preg_replace('/\s+/', '', $code) ?? '';
    if (!preg_match('/^\d{' . TOTP_DIGITS . '}$/', $code)) {
        return null;
    }
    $current = intdiv($now ?? time(), TOTP_STEP);
    for ($d = -1; $d <= 1; $d++) {
        $step = $current + $d;
        if ($step > $lastStep && hash_equals(totpCodeAt($secretBase32, $step), $code)) {
            return $step;
        }
    }

    return null;
}

function totpOtpauthUri(string $secretBase32, string $account, string $issuer): string
{
    return 'otpauth://totp/' . rawurlencode($issuer . ':' . $account) . '?secret=' . $secretBase32
        . '&issuer=' . rawurlencode($issuer) . '&algorithm=SHA1&digits=' . TOTP_DIGITS . '&period=' . TOTP_STEP;
}

function totpKeyFile(): string
{
    return dirname(dirname((string) authConfig()['users_file'])) . DIRECTORY_SEPARATOR . 'totp-key.bin';
}

function totpKey(): string
{
    $file = totpKeyFile();
    if (!is_file($file)) {
        $key = random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
        if (file_put_contents($file, $key, LOCK_EX) === false) {
            throw new RuntimeException('Schlüsseldatei für die Zwei-Faktor-Anmeldung konnte nicht angelegt werden.');
        }
        @chmod($file, 0600);
    }
    $key = (string) file_get_contents($file);
    if (strlen($key) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
        throw new RuntimeException('Schlüsseldatei der Zwei-Faktor-Anmeldung ist ungültig.');
    }

    return $key;
}

function totpEncrypt(string $plain): string
{
    $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

    return base64_encode($nonce . sodium_crypto_secretbox($plain, $nonce, totpKey()));
}

function totpDecrypt(string $encoded): ?string
{
    $raw = base64_decode($encoded, true);
    if ($raw === false || strlen($raw) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
        return null;
    }
    $plain = sodium_crypto_secretbox_open(
        substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),
        substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),
        totpKey()
    );

    return $plain === false ? null : $plain;
}

/** Wiederherstellungscodes: Klartext (einmal anzeigen) und Hashes (speichern). */
function totpGenerateRecoveryCodes(): array
{
    $plain = [];
    for ($i = 0; $i < TOTP_RECOVERY_COUNT; $i++) {
        $plain[] = strtolower(substr(totpBase32Encode(random_bytes(7)), 0, 5) . '-' . substr(totpBase32Encode(random_bytes(7)), 0, 5));
    }

    return ['plain' => $plain, 'hashes' => array_map('totpRecoveryHash', $plain)];
}

function totpRecoveryHash(string $code): string
{
    return hash_hmac('sha256', strtolower(preg_replace('/[^a-z0-9]/i', '', $code) ?? ''), totpKey());
}

function userTotpEnabled(?array $user): bool
{
    return $user !== null && !empty($user['totp']['secret_enc']);
}

function twoFactorConfig(): array
{
    $cfg = authConfig()['two_factor'] ?? [];

    return [
        'enabled' => !array_key_exists('enabled', $cfg) || !empty($cfg['enabled']),
        'required_for_admins' => !empty($cfg['required_for_admins']),
        'issuer' => trim((string) ($cfg['issuer'] ?? '')) !== '' ? trim((string) $cfg['issuer']) : (string) (authConfig()['app_name'] ?? 'Anmeldung'),
    ];
}

/** Muss dieser Benutzer beim Anmelden einen zweiten Faktor nachweisen oder einrichten? */
function userNeedsTwoFactor(array $user): bool
{
    $cfg = twoFactorConfig();
    if (!$cfg['enabled']) {
        return false;
    }

    return userTotpEnabled($user) || ($cfg['required_for_admins'] && !empty($user['is_admin']));
}

function updateUserTotpRecord(string $normalizedUsername, ?array $totp)
{
    $updated = mutateUsersStore(function (array &$store) use ($normalizedUsername, $totp) {
        foreach ($store['users'] as &$user) {
            if (($user['username_normalized'] ?? '') !== $normalizedUsername) {
                continue;
            }
            if ($totp === null) {
                unset($user['totp']);
            } else {
                $user['totp'] = $totp;
            }
            $user['updated_at'] = date(DATE_ATOM);

            return $user;
        }

        throw new RuntimeException('Benutzer nicht gefunden.');
    });
    if (is_array($updated)) {
        persistUserProfile($updated);
    }

    return $updated;
}

/** Zwei-Faktor einschalten: Geheimnis speichern, gespeicherte „angemeldet bleiben“-Geräte abmelden. */
function enableUserTotp(string $normalizedUsername, string $secretBase32, array $recoveryHashes, int $step): void
{
    updateUserTotpRecord($normalizedUsername, [
        'secret_enc' => totpEncrypt($secretBase32),
        'last_step' => $step,
        'recovery' => array_values($recoveryHashes),
        'enabled_at' => date(DATE_ATOM),
    ]);
    revokeAllUserPersistentLogins($normalizedUsername);
}

function disableUserTotp(string $normalizedUsername): void
{
    updateUserTotpRecord($normalizedUsername, null);
    revokeAllUserPersistentLogins($normalizedUsername);
}

function revokeAllUserPersistentLogins(string $normalizedUsername): void
{
    mutateUserPersistentLoginTokensStore($normalizedUsername, function (array &$store) {
        $store['tokens'] = [];
    });
}

/**
 * Zweiten Faktor prüfen: TOTP-Code oder Wiederherstellungscode (wird verbraucht). true bei Erfolg.
 */
function verifyUserSecondFactor(array $user, string $input): bool
{
    if (!userTotpEnabled($user)) {
        return false;
    }
    $secret = totpDecrypt((string) $user['totp']['secret_enc']);
    if ($secret === null) {
        return false;
    }
    $norm = (string) $user['username_normalized'];
    $step = totpVerify($secret, $input, (int) ($user['totp']['last_step'] ?? 0));
    if ($step !== null) {
        $t = $user['totp'];
        $t['last_step'] = $step;
        updateUserTotpRecord($norm, $t);

        return true;
    }
    $clean = strtolower(preg_replace('/[^a-z0-9]/i', '', $input) ?? '');
    if (strlen($clean) === 10) {
        $hash = totpRecoveryHash($clean);
        $rest = [];
        $found = false;
        foreach ((array) ($user['totp']['recovery'] ?? []) as $h) {
            if (!$found && hash_equals((string) $h, $hash)) {
                $found = true;
                continue;
            }
            $rest[] = $h;
        }
        if ($found) {
            $t = $user['totp'];
            $t['recovery'] = $rest;
            updateUserTotpRecord($norm, $t);

            return true;
        }
    }

    return false;
}
