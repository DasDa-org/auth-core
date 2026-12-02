<?php
declare(strict_types=1);


requireGuest();

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    redirectTo(authRoute('login'));
}

$redirect = safeRedirectPath($_POST['redirect'] ?? authRoute('after_login'), authRoute('after_login'));

if (!isValidCsrfToken($_POST['csrf_token'] ?? null)) {
    setFlash('error', 'Die Sitzung ist abgelaufen. Bitte versuche es erneut.');
    redirectTo(authRoute('login') . '?redirect=' . rawurlencode($redirect));
}

$username = trim((string) ($_POST['username'] ?? ''));
$password = (string) ($_POST['password'] ?? '');

if ($username === '' || $password === '') {
    setFlash('error', 'Bitte Benutzername und Passwort eingeben.');
    redirectTo(authRoute('login') . '?redirect=' . rawurlencode($redirect));
}

$gesperrt = authGuardLockedSeconds($username);
if ($gesperrt > 0) {
    setFlash('error', authGuardMessage($gesperrt));
    redirectTo(authRoute('login') . '?redirect=' . rawurlencode($redirect));
}

$user = verifyUserCredentials($username, $password);
if ($user === null) {
    authGuardFailure($username);
    $gesperrt = authGuardLockedSeconds($username);
    setFlash('error', $gesperrt > 0 ? authGuardMessage($gesperrt) : 'Benutzername oder Passwort sind ungültig.');
    redirectTo(authRoute('login') . '?redirect=' . rawurlencode($redirect));
}

authGuardSuccess($username);

// Zweiter Faktor nötig (oder noch einzurichten)? Dann noch keine Sitzung, sondern Wartezustand.
if (userNeedsTwoFactor($user)) {
    twoFactorPendingStart($user, $redirect);
    redirectTo(authRoute(userTotpEnabled($user) ? 'two_factor' : 'two_factor_setup'));
}

establishAuthenticatedSession($user);
rememberUser($user, currentPersistentLoginCookie());
setFlash('success', 'Erfolgreich angemeldet.');
redirectTo($redirect);
