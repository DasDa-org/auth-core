<?php
declare(strict_types=1);

/**
 * Nur Adressen aus privaten Netzen (Docker-Netz, Tailscale-Proxy, localhost) dürfen X-Forwarded-* setzen.
 */
function authIsTrustedProxy(?string $addr = null): bool
{
    $addr = $addr ?? (string) ($_SERVER['REMOTE_ADDR'] ?? '');
    if (filter_var($addr, FILTER_VALIDATE_IP) === false) {
        return false;
    }
    if (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
        return true; // 10/8, 172.16/12, 192.168/16, 127/8, fc00::/7, ::1
    }
    // Tailscale / CGNAT 100.64.0.0/10
    $long = ip2long($addr);

    return $long !== false && ($long & 0xFFC00000) === 0x64400000;
}

/** Wurde die Seite über HTTPS aufgerufen (direkt oder hinter dem TLS-Proxy)? */
function authRequestIsHttps(): bool
{
    if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
        return true;
    }

    return authIsTrustedProxy() && strtolower(trim((string) ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? ''))) === 'https';
}

/** Echte Client-Adresse (hinter dem Funnel aus X-Forwarded-For, sonst REMOTE_ADDR). */
function authClientIp(): string
{
    $remote = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
    if (authIsTrustedProxy($remote) && !empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        $teile = array_map('trim', explode(',', (string) $_SERVER['HTTP_X_FORWARDED_FOR']));
        // Der am weitesten rechts stehende nicht vertrauenswürdige Eintrag ist der Client
        for ($i = count($teile) - 1; $i >= 0; $i--) {
            if (filter_var($teile[$i], FILTER_VALIDATE_IP) !== false && !authIsTrustedProxy($teile[$i])) {
                return $teile[$i];
            }
        }
        $erste = $teile[0] ?? '';
        if (filter_var($erste, FILTER_VALIDATE_IP) !== false) {
            return $erste;
        }
    }

    return $remote !== '' ? $remote : '0.0.0.0';
}

/** Allgemeine Sicherheits-Header (ohne strenge CSP, da die Seiten Inline-Skripte/-Styles nutzen). */
function authSendSecurityHeaders(): void
{
    if (PHP_SAPI === 'cli' || headers_sent()) {
        return;
    }
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: SAMEORIGIN');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('Permissions-Policy: geolocation=(), microphone=(), payment=(), usb=()');
    header('Cross-Origin-Opener-Policy: same-origin');
    if (authRequestIsHttps()) {
        header('Strict-Transport-Security: max-age=31536000');
    }
    header_remove('X-Powered-By');
}
