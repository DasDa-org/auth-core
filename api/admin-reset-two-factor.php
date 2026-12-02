<?php
declare(strict_types=1);

requireAdmin();

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    redirectTo(authRoute('users'));
}
if (!isValidCsrfToken($_POST['csrf_token'] ?? null)) {
    setFlash('error', 'Die Sitzung ist abgelaufen. Bitte versuche es erneut.');
    redirectTo(authRoute('users'));
}

$target = findUserByNormalizedUsername(normalizeUsername((string) ($_POST['username'] ?? '')));
$self = currentUser();
if ($target === null) {
    setFlash('error', 'Benutzer nicht gefunden.');
} elseif ($self !== null && (string) $self['username_normalized'] === (string) $target['username_normalized']) {
    setFlash('error', 'Das eigene Konto kann nur im Profil geändert werden.');
} elseif (!userTotpEnabled($target)) {
    setFlash('error', 'Für ' . $target['username'] . ' ist keine Zwei-Faktor-Anmeldung eingerichtet.');
} else {
    disableUserTotp((string) $target['username_normalized']);
    error_log('[auth-core] Zwei-Faktor zurückgesetzt für ' . $target['username'] . ' durch ' . ($self['username'] ?? '?'));
    setFlash('success', 'Zwei-Faktor-Anmeldung von ' . $target['username'] . ' wurde zurückgesetzt.');
}
redirectTo(authRoute('users'));
