<?php
declare(strict_types=1);

/**
 * Bremse gegen Passwort-Raten (gestufte Sperre, keine Dauersperre).
 *
 * Je Benutzername: ab 5 Fehlversuchen innerhalb von 15 Minuten Sperre 1 Minute, jede weitere Fehleingabe verdoppelt (max. 30 Minuten).
 * Je IP-Adresse: ab 20 Fehlversuchen innerhalb von 15 Minuten Sperre 15 Minuten.
 * Eine erfolgreiche Anmeldung setzt den Zähler des Benutzers zurück. Zustand: storage/auth/login-attempts.json (mit flock).
 */
const AUTH_GUARD_FENSTER = 900;
const AUTH_GUARD_USER_FREI = 4;      // so viele Fehlversuche bleiben ohne Sperre
const AUTH_GUARD_USER_MIN = 60;
const AUTH_GUARD_USER_MAX = 1800;
const AUTH_GUARD_IP_GRENZE = 20;
const AUTH_GUARD_IP_SPERRE = 900;

function authGuardFile(): string
{
    return dirname(dirname((string) authConfig()['users_file'])) . DIRECTORY_SEPARATOR . 'login-attempts.json';
}

/** Führt $fn(array &$daten) unter Dateisperre aus und speichert die geänderten Daten. */
function authGuardMutate(callable $fn)
{
    $file = authGuardFile();
    $fh = @fopen($file, 'c+');
    if ($fh === false) {
        return $fn($leer = ['user' => [], 'ip' => []]);
    }
    try {
        flock($fh, LOCK_EX);
        $roh = stream_get_contents($fh);
        $daten = json_decode((string) $roh, true);
        if (!is_array($daten)) {
            $daten = [];
        }
        $daten += ['user' => [], 'ip' => []];
        $jetzt = time();
        foreach (['user', 'ip'] as $art) {
            foreach ($daten[$art] as $k => $e) {
                if (($e['letzte'] ?? 0) < $jetzt - 2 * AUTH_GUARD_USER_MAX && ($e['gesperrt_bis'] ?? 0) < $jetzt) {
                    unset($daten[$art][$k]);
                }
            }
        }
        $ergebnis = $fn($daten);
        ftruncate($fh, 0);
        rewind($fh);
        fwrite($fh, json_encode($daten, JSON_UNESCAPED_UNICODE));
        fflush($fh);
        @chmod($file, 0640);

        return $ergebnis;
    } finally {
        flock($fh, LOCK_UN);
        fclose($fh);
    }
}

function authGuardUserKey(string $username): string
{
    return hash('sha256', mb_strtolower(trim($username)));
}

/** Verbleibende Sperrzeit in Sekunden (0 = frei). Prüft Benutzername und IP. */
function authGuardLockedSeconds(string $username): int
{
    $ukey = authGuardUserKey($username);
    $ip = authClientIp();

    return authGuardMutate(function (array &$d) use ($ukey, $ip): int {
        $jetzt = time();
        $rest = max((int) ($d['user'][$ukey]['gesperrt_bis'] ?? 0), (int) ($d['ip'][$ip]['gesperrt_bis'] ?? 0)) - $jetzt;

        return $rest > 0 ? $rest : 0;
    });
}

/** Fehlversuch festhalten und Sperre setzen. */
function authGuardFailure(string $username): void
{
    $ukey = authGuardUserKey($username);
    $ip = authClientIp();
    authGuardMutate(function (array &$d) use ($ukey, $ip): void {
        $jetzt = time();
        $u = $d['user'][$ukey] ?? ['zahl' => 0, 'start' => $jetzt, 'gesperrt_bis' => 0, 'letzte' => $jetzt];
        if ($jetzt - (int) ($u['letzte'] ?? 0) > AUTH_GUARD_FENSTER && ($u['gesperrt_bis'] ?? 0) < $jetzt) {
            $u = ['zahl' => 0, 'start' => $jetzt, 'gesperrt_bis' => 0, 'letzte' => $jetzt];
        }
        $u['zahl'] = (int) $u['zahl'] + 1;
        $u['letzte'] = $jetzt;
        if ($u['zahl'] > AUTH_GUARD_USER_FREI) {
            $stufe = $u['zahl'] - AUTH_GUARD_USER_FREI - 1;
            $u['gesperrt_bis'] = $jetzt + min(AUTH_GUARD_USER_MAX, AUTH_GUARD_USER_MIN * (2 ** min($stufe, 10)));
        }
        $d['user'][$ukey] = $u;

        $i = $d['ip'][$ip] ?? ['zahl' => 0, 'start' => $jetzt, 'gesperrt_bis' => 0, 'letzte' => $jetzt];
        if ($jetzt - (int) ($i['start'] ?? 0) > AUTH_GUARD_FENSTER && ($i['gesperrt_bis'] ?? 0) < $jetzt) {
            $i = ['zahl' => 0, 'start' => $jetzt, 'gesperrt_bis' => 0, 'letzte' => $jetzt];
        }
        $i['zahl'] = (int) $i['zahl'] + 1;
        $i['letzte'] = $jetzt;
        if ($i['zahl'] >= AUTH_GUARD_IP_GRENZE) {
            $i['gesperrt_bis'] = $jetzt + AUTH_GUARD_IP_SPERRE;
            $i['zahl'] = 0;
            $i['start'] = $jetzt;
        }
        $d['ip'][$ip] = $i;
    });
}

/** Erfolgreiche Anmeldung: Zähler des Benutzers löschen. */
function authGuardSuccess(string $username): void
{
    $ukey = authGuardUserKey($username);
    authGuardMutate(function (array &$d) use ($ukey): void {
        unset($d['user'][$ukey]);
    });
}

/** Text für die Sperrmeldung. */
function authGuardMessage(int $sekunden): string
{
    $min = (int) ceil($sekunden / 60);

    return 'Zu viele Fehlversuche. Bitte in ' . $min . ($min === 1 ? ' Minute' : ' Minuten') . ' erneut versuchen.';
}
