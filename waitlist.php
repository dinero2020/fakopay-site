<?php
/*
 * FakoPay launch waitlist. Receives the email form on the home and How it works pages.
 *
 * Stores one CSV line per new address (UTC time, email, language) OUTSIDE the web root:
 *   ~/domains/fakopay.com/private/waitlist.csv   (Hostinger File Manager, one level above public_html)
 * Nothing else is kept: no name, no phone, no IP address in the list.
 *
 * Spam and abuse: a hidden honeypot field, and at most 5 submissions per hour per visitor
 * (the visitor's IP is kept only as a salted hash, in a separate file, for one hour).
 * The answer is the same whether the address is new or already on the list.
 */
declare(strict_types=1);

const MAX_PER_HOUR = 5;
const WINDOW = 3600;

$lang = (($_POST['lang'] ?? '') === 'fr') ? 'fr' : 'en';
$pages = [
    'en' => ['ok' => '/thanks/', 'bad' => '/try-again/', 'home' => '/'],
    'fr' => ['ok' => '/fr/merci/', 'bad' => '/fr/reessayer/', 'home' => '/fr/'],
];

function go(string $path): never
{
    header('Cache-Control: no-store');
    header('Location: ' . $path, true, 303);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    go($pages[$lang]['home']);
}

// Honeypot: people never see or fill this field. Pretend it worked.
if (trim((string)($_POST['website'] ?? '')) !== '') {
    go($pages[$lang]['ok']);
}

$dir = getenv('FAKOPAY_WAITLIST_DIR') ?: dirname(__DIR__) . '/private';
if (!is_dir($dir) && !mkdir($dir, 0700, true) && !is_dir($dir)) {
    http_response_code(500);
    exit;
}

// Rate limit per visitor, keyed by a salted hash of the IP address.
$saltFile = $dir . '/waitlist-salt';
if (!is_file($saltFile)) {
    file_put_contents($saltFile, bin2hex(random_bytes(32)), LOCK_EX);
    chmod($saltFile, 0600);
}
$salt = trim((string)file_get_contents($saltFile));
$visitor = hash('sha256', $salt . '|' . ($_SERVER['REMOTE_ADDR'] ?? ''));
$now = time();

$rateFp = fopen($dir . '/waitlist-rate.json', 'c+');
if ($rateFp === false || !flock($rateFp, LOCK_EX)) {
    http_response_code(503);
    exit;
}
$rates = json_decode((string)stream_get_contents($rateFp), true);
$rates = is_array($rates) ? $rates : [];
foreach ($rates as $k => $times) {
    $rates[$k] = array_values(array_filter((array)$times, fn($t) => is_int($t) && $t > $now - WINDOW));
    if ($rates[$k] === []) {
        unset($rates[$k]);
    }
}
$limited = count($rates[$visitor] ?? []) >= MAX_PER_HOUR;
if (!$limited) {
    $rates[$visitor][] = $now;
}
ftruncate($rateFp, 0);
rewind($rateFp);
fwrite($rateFp, json_encode($rates));
fflush($rateFp);
flock($rateFp, LOCK_UN);
fclose($rateFp);
if ($limited) {
    go($pages[$lang]['bad']);
}

// Email: plain address only. Refuse anything a spreadsheet could read as a formula.
$email = strtolower(trim((string)($_POST['email'] ?? '')));
if (strlen($email) > 254 || filter_var($email, FILTER_VALIDATE_EMAIL) === false
    || preg_match('/^[=+\-@]/', $email) || preg_match('/[,"\r\n]/', $email)) {
    go($pages[$lang]['bad']);
}

$listFile = $dir . '/waitlist.csv';
$fp = fopen($listFile, 'c+');
if ($fp === false || !flock($fp, LOCK_EX)) {
    http_response_code(503);
    exit;
}
$known = false;
while (($row = fgetcsv($fp, 0, ',', '"', '')) !== false) {
    if (($row[1] ?? null) === $email) {
        $known = true;
        break;
    }
}
if (!$known) {
    fseek($fp, 0, SEEK_END);
    if (ftell($fp) === 0) {
        fwrite($fp, "time_utc,email,language\n");
    }
    fwrite($fp, gmdate('Y-m-d H:i:s') . ',' . $email . ',' . $lang . "\n");
    fflush($fp);
}
flock($fp, LOCK_UN);
fclose($fp);
@chmod($listFile, 0600);

go($pages[$lang]['ok']);
