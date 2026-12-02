<?php
declare(strict_types=1);

/**
 * Zwei-Faktor-Anmeldung: Ablauf, Seiten und Aktionen (Berechnung in totp.php).
 *
 * Nach dem Passwort wird bei Benutzern mit Zwei-Faktor (oder Administratoren, wenn two_factor.required_for_admins gesetzt ist)
 * noch keine Sitzung angelegt, sondern ein "Wartezustand" ($_SESSION['auth_2fa_pending']). Erst nach dem zweiten Faktor
 * (oder nach der Einrichtung) folgt establishAuthenticatedSession() und "angemeldet bleiben".
 */
const AUTH_2FA_PENDING_SECONDS = 600;

function twoFactorPending(): ?array
{
    $p = $_SESSION['auth_2fa_pending'] ?? null;
    if (!is_array($p) || (int) ($p['at'] ?? 0) < time() - AUTH_2FA_PENDING_SECONDS) {
        unset($_SESSION['auth_2fa_pending']);

        return null;
    }
    $user = findUserByNormalizedUsername((string) ($p['user'] ?? ''));
    if ($user === null || empty($user['is_active'])) {
        unset($_SESSION['auth_2fa_pending']);

        return null;
    }

    return $p;
}

function twoFactorPendingStart(array $user, string $redirect): void
{
    unset($_SESSION['auth_2fa_setup_secret'], $_SESSION['auth_2fa_new_codes']);
    $_SESSION['auth_2fa_pending'] = ['user' => (string) $user['username_normalized'], 'redirect' => $redirect, 'at' => time()];
}

function twoFactorFinishLogin(array $user): string
{
    $p = $_SESSION['auth_2fa_pending'] ?? [];
    $redirect = (string) ($p['redirect'] ?? authRoute('after_login'));
    unset($_SESSION['auth_2fa_pending']);
    establishAuthenticatedSession($user);
    $_SESSION['auth_2fa_ok'] = true;
    rememberUser($user, currentPersistentLoginCookie());

    return $redirect;
}

/** Benutzer, um den es geht: der im Wartezustand oder der angemeldete. [user|null, pending|null] */
function twoFactorSubject(): array
{
    $p = twoFactorPending();
    if ($p !== null) {
        return [findUserByNormalizedUsername((string) $p['user']), $p];
    }

    return [currentUser(), null];
}

/**
 * Ist zweiter Faktor Pflicht, aber noch nicht eingerichtet? Dann darf der Administrator (auch mit alter Sitzung
 * oder altem "angemeldet bleiben") nur die Einrichtungsseite benutzen.
 */
function authEnforceTwoFactor(): void
{
    if (PHP_SAPI === 'cli') {
        return;
    }
    $user = currentUser();
    $cfg = twoFactorConfig();
    if ($user === null || !$cfg['enabled'] || !$cfg['required_for_admins'] || empty($user['is_admin']) || userTotpEnabled($user)) {
        return;
    }
    $script = basename((string) ($_SERVER['SCRIPT_NAME'] ?? ''));
    $erlaubt = [];
    foreach (['two_factor_setup', 'api_two_factor', 'logout', 'api_logout', 'brand_logo'] as $r) {
        $erlaubt[] = basename((string) (authConfig()['routes'][$r] ?? ''));
    }
    if (in_array($script, $erlaubt, true)) {
        return;
    }
    if (wantsJsonResponse() || strpos((string) ($_SERVER['SCRIPT_NAME'] ?? ''), 'api') !== false) {
        respondJson(['success' => false, 'error' => 'Zwei-Faktor-Anmeldung muss zuerst eingerichtet werden.', 'redirect' => authRoute('two_factor_setup')], 403);
    }
    redirectTo(authRoute('two_factor_setup'));
}

function twoFactorBack(string $name): string
{
    return authRoute($name);
}

/** Seite: Code eingeben (zweiter Schritt der Anmeldung). */
function authTwoFactorPage(): void
{
    $p = twoFactorPending();
    if ($p === null) {
        redirectTo(authRoute(currentUser() !== null ? 'home' : 'login'));
    }
    $user = findUserByNormalizedUsername((string) $p['user']);
    if (!userTotpEnabled($user)) {
        redirectTo(authRoute('two_factor_setup'));
    }
    $content = '
    <h1>Zwei-Faktor-Anmeldung</h1>
    <p class="lead">Gib den 6-stelligen Code aus deiner Authenticator-App ein. Ohne Handy kannst du einen Wiederherstellungscode verwenden.</p>
    <form action="' . e(authRoute('api_two_factor')) . '" method="post">
        ' . csrfInput() . '
        <input type="hidden" name="action" value="verify">
        <label>
            Code
            <input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" autocapitalize="off" spellcheck="false" required autofocus>
        </label>
        <div class="actions">
            <button type="submit">Anmelden</button>
            <button type="submit" name="action" value="cancel" formnovalidate class="button-secondary">Abbrechen</button>
        </div>
    </form>';
    renderPage('Zwei-Faktor-Anmeldung', $content, ['nav_links' => [['href' => authRoute('login'), 'label' => 'Login']]]);
}

/** Seite: Zwei-Faktor einrichten (Pflicht beim Login oder freiwillig aus dem Profil). */
function authTwoFactorSetupPage(): void
{
    [$user, $pending] = twoFactorSubject();
    if ($user === null) {
        redirectTo(authRoute('login'));
    }
    $account = (string) ($user['username'] ?? '');
    $cfg = twoFactorConfig();

    // Neue Wiederherstellungscodes einmalig anzeigen
    $codes = $_SESSION['auth_2fa_new_codes'] ?? null;
    if (is_array($codes) && $codes !== []) {
        unset($_SESSION['auth_2fa_new_codes']);
        $list = '';
        foreach ($codes as $c) {
            $list .= '<li><code>' . e((string) $c) . '</code></li>';
        }
        $weiter = isset($_SESSION['auth_2fa_next']) ? (string) $_SESSION['auth_2fa_next'] : authRoute('profile');
        unset($_SESSION['auth_2fa_next']);
        $content = '
    <h1>Wiederherstellungscodes</h1>
    <p class="lead">Die Zwei-Faktor-Anmeldung ist aktiv. Speichere diese Codes sicher (z. B. im Passwortmanager). Jeder Code funktioniert <strong>einmal</strong>, falls das Handy fehlt. Sie werden nur jetzt angezeigt.</p>
    <ul class="recovery-codes" style="columns:2;list-style:none;padding:0;font-size:1.1rem;line-height:1.9">' . $list . '</ul>
    <div class="actions"><a class="button" href="' . e($weiter) . '">Ich habe die Codes gespeichert</a></div>';
        renderPage('Wiederherstellungscodes', $content, []);

        return;
    }

    if (userTotpEnabled($user)) {
        redirectTo(authRoute('profile'));
    }

    if (empty($_SESSION['auth_2fa_setup_secret']) || !is_string($_SESSION['auth_2fa_setup_secret'])) {
        $_SESSION['auth_2fa_setup_secret'] = totpGenerateSecret();
    }
    $secret = $_SESSION['auth_2fa_setup_secret'];
    $uri = totpOtpauthUri($secret, $account, $cfg['issuer']);
    $pflicht = $pending !== null || (!empty($user['is_admin']) && $cfg['required_for_admins']);
    $qrLib = @file_get_contents(dirname(__DIR__) . '/assets/qrcode.min.js');
    $qrScript = $qrLib !== false
        ? '<script>' . $qrLib . '</script><script>(function(){try{var q=qrcode(0,"M");q.addData(' . json_encode($uri) . ');q.make();document.getElementById("tfQr").innerHTML=q.createSvgTag(5,0);}catch(e){}})();</script>'
        : '';
    $abbruch = $pending !== null
        ? '<button type="submit" name="action" value="cancel" formnovalidate class="button-secondary">Abbrechen</button>'
        : '<a class="button button-secondary" href="' . e(authRoute($pflicht ? 'logout' : 'profile')) . '">' . ($pflicht ? 'Abmelden' : 'Abbrechen') . '</a>';
    $content = '
    <h1>Zwei-Faktor-Anmeldung einrichten</h1>
    <p class="lead">' . ($pflicht ? 'Für Administratoren ist ein zweiter Faktor Pflicht. ' : '') . 'Richte eine Authenticator-App ein (z. B. Microsoft Authenticator, Google Authenticator, Aegis).</p>
    <ol>
        <li>Scanne den QR-Code in der App oder gib den Schlüssel von Hand ein.</li>
        <li>Gib den 6-stelligen Code aus der App ein und bestätige.</li>
    </ol>
    <div id="tfQr" style="width:200px;max-width:100%;background:#fff;padding:8px;margin:12px 0"></div>
    <p class="meta">Schlüssel: <code style="user-select:all;letter-spacing:.08em">' . e(trim(chunk_split($secret, 4, ' '))) . '</code><br>
    <a href="' . e($uri) . '">Auf diesem Gerät in der App öffnen</a></p>
    <form action="' . e(authRoute('api_two_factor')) . '" method="post">
        ' . csrfInput() . '
        <input type="hidden" name="action" value="enable">
        <label>
            Code aus der App
            <input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" autocapitalize="off" spellcheck="false" required autofocus>
        </label>
        <div class="actions">
            <button type="submit">Bestätigen und aktivieren</button>
            ' . $abbruch . '
        </div>
    </form>' . $qrScript;
    renderPage('Zwei-Faktor einrichten', $content, $pending === null ? ['auth_bottom' => [
        'username' => $account,
        'roleLabel' => !empty($user['is_admin']) ? 'Admin' : null,
        'profileUrl' => authContextUrl('profile_url'),
        'logoutUrl' => authContextUrl('logout_url'),
    ]] : ['nav_links' => [['href' => authRoute('login'), 'label' => 'Login']]]);
}

/** Bereich für profile.php: Status und Verwaltung. */
function authTwoFactorProfilePanel(array $user): string
{
    $cfg = twoFactorConfig();
    if (!$cfg['enabled']) {
        return '';
    }
    $pflicht = $cfg['required_for_admins'] && !empty($user['is_admin']);
    $api = e(authRoute('api_two_factor'));
    if (!userTotpEnabled($user)) {
        return '
        <div class="panel">
            <h2>Zwei-Faktor-Anmeldung</h2>
            <p class="meta">Nicht eingerichtet. Mit einer Authenticator-App wird die Anmeldung zusätzlich geschützt.</p>
            <div class="actions"><a class="button" href="' . e(authRoute('two_factor_setup')) . '">Einrichten</a></div>
        </div>';
    }
    $rest = count((array) ($user['totp']['recovery'] ?? []));
    $seit = (string) ($user['totp']['enabled_at'] ?? '');
    $seitText = $seit !== '' ? ' seit ' . date('d.m.Y', (int) strtotime($seit)) : '';
    $aus = $pflicht
        ? '<p class="meta">Für Administratoren ist die Zwei-Faktor-Anmeldung Pflicht und kann nicht ausgeschaltet werden. Bei Verlust des Handys setzt ein anderer Administrator sie zurück.</p>'
        : '<form action="' . $api . '" method="post" onsubmit="return confirm(\'Zwei-Faktor-Anmeldung wirklich ausschalten?\')">' . csrfInput() . '<input type="hidden" name="action" value="disable">
            <label>Passwort zur Bestätigung<input type="password" name="current_password" autocomplete="current-password" required></label>
            <div class="actions"><button type="submit" class="button-danger">Ausschalten</button></div></form>';

    return '
        <div class="panel">
            <h2>Zwei-Faktor-Anmeldung</h2>
            <p class="meta">Aktiv' . e($seitText) . '. Noch ' . $rest . ' unbenutzte Wiederherstellungscodes.</p>
            <form action="' . $api . '" method="post">' . csrfInput() . '<input type="hidden" name="action" value="regenerate">
                <label>Neue Wiederherstellungscodes erzeugen (aktueller Code aus der App)<input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" required></label>
                <div class="actions"><button type="submit" class="button-secondary">Neue Codes erzeugen</button></div>
            </form>
            ' . $aus . '
        </div>';
}

/** Aktionen (POST): verify, enable, disable, regenerate, cancel. */
function authTwoFactorApi(): void
{
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
        redirectTo(authRoute('login'));
    }
    $action = (string) ($_POST['action'] ?? '');
    if (!isValidCsrfToken($_POST['csrf_token'] ?? null)) {
        setFlash('error', 'Die Sitzung ist abgelaufen. Bitte versuche es erneut.');
        redirectTo(authRoute(twoFactorPending() !== null ? 'two_factor' : 'login'));
    }
    if ($action === 'cancel') {
        unset($_SESSION['auth_2fa_pending'], $_SESSION['auth_2fa_setup_secret']);
        redirectTo(authRoute('login'));
    }
    [$user, $pending] = twoFactorSubject();
    if ($user === null) {
        redirectTo(authRoute('login'));
    }
    $norm = (string) $user['username_normalized'];
    $guardKey = 'tf:' . $norm;
    $code = trim((string) ($_POST['code'] ?? ''));
    $pruefen = static function (callable $ok) use ($guardKey): bool {
        $gesperrt = authGuardLockedSeconds($guardKey);
        if ($gesperrt > 0) {
            setFlash('error', authGuardMessage($gesperrt));

            return false;
        }
        if (!$ok()) {
            authGuardFailure($guardKey);
            $g = authGuardLockedSeconds($guardKey);
            setFlash('error', $g > 0 ? authGuardMessage($g) : 'Der Code ist ungültig oder abgelaufen.');

            return false;
        }
        authGuardSuccess($guardKey);

        return true;
    };

    switch ($action) {
        case 'verify':
            if ($pending === null || !userTotpEnabled($user)) {
                redirectTo(authRoute('login'));
            }
            if (!$pruefen(static fn() => verifyUserSecondFactor($user, $code))) {
                redirectTo(authRoute('two_factor'));
            }
            $redirect = twoFactorFinishLogin($user);
            setFlash('success', 'Erfolgreich angemeldet.');
            redirectTo($redirect);
            break;

        case 'enable':
            if (userTotpEnabled($user)) {
                redirectTo(authRoute('profile'));
            }
            $secret = (string) ($_SESSION['auth_2fa_setup_secret'] ?? '');
            $step = null;
            if ($secret === '' || !$pruefen(static function () use ($secret, $code, &$step): bool {
                $step = totpVerify($secret, $code, 0);

                return $step !== null;
            })) {
                redirectTo(authRoute('two_factor_setup'));
            }
            $rec = totpGenerateRecoveryCodes();
            enableUserTotp($norm, $secret, $rec['hashes'], (int) $step);
            unset($_SESSION['auth_2fa_setup_secret']);
            if ($pending !== null) {
                $next = twoFactorFinishLogin(findUserByNormalizedUsername($norm) ?? $user);
            }
            $_SESSION['auth_2fa_ok'] = true;
            $_SESSION['auth_2fa_new_codes'] = $rec['plain'];
            if (isset($next)) {
                $_SESSION['auth_2fa_next'] = $next;
            }
            redirectTo(authRoute('two_factor_setup'));
            break;

        case 'regenerate':
            if ($pending !== null || !userTotpEnabled($user)) {
                redirectTo(authRoute('profile'));
            }
            if (!$pruefen(static fn() => verifyUserSecondFactor($user, $code))) {
                redirectTo(authRoute('profile'));
            }
            $fresh = findUserByNormalizedUsername($norm) ?? $user;
            $rec = totpGenerateRecoveryCodes();
            $t = (array) $fresh['totp'];
            $t['recovery'] = $rec['hashes'];
            updateUserTotpRecord($norm, $t);
            $_SESSION['auth_2fa_new_codes'] = $rec['plain'];
            redirectTo(authRoute('two_factor_setup'));
            break;

        case 'disable':
            if ($pending !== null || !userTotpEnabled($user)) {
                redirectTo(authRoute('profile'));
            }
            if (!empty($user['is_admin']) && twoFactorConfig()['required_for_admins']) {
                setFlash('error', 'Für Administratoren ist die Zwei-Faktor-Anmeldung Pflicht.');
                redirectTo(authRoute('profile'));
            }
            if (!$pruefen(static fn() => password_verify((string) ($_POST['current_password'] ?? ''), (string) $user['password_hash']))) {
                redirectTo(authRoute('profile'));
            }
            disableUserTotp($norm);
            setFlash('success', 'Zwei-Faktor-Anmeldung ausgeschaltet.');
            redirectTo(authRoute('profile'));
            break;
    }
    redirectTo(authRoute('login'));
}
