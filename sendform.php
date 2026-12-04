<?php
/**
 * Универсальный обработчик заявок (v3, 2026-11-24).
 * Один файл развёрнут на нескольких сайтах аккаунта nickwork.
 * Получатель ВСЕГДА: mikograd@gmail.com. Отправка — mail() этого хостинга.
 * Логи — вне public_html (form_log/).
 *
 * v3 закрывает канал спама «слепой POST с одним произвольным полем»:
 *  - маркеры сканеров ищутся и в именах полей $_POST, а не только в php://input
 *    (для multipart/form-data php://input пуст — поэтому v2 их не видел);
 *  - отбрасываются запросы без осмысленных полей;
 *  - проверяются Origin/Referer;
 *  - лимит: 5 заявок в час и 12 в сутки с одного IP;
 *  - опциональная капча: если рядом лежит form_captcha.php с ключом Yandex
 *    SmartCaptcha, токен проверяется; без файла шаг пропускается.
 */
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    http_response_code(405);
    echo json_encode(['ok' => false, 'error' => 'POST only']);
    exit;
}

$TO      = 'mikograd@gmail.com';
$host    = preg_replace('/[^a-z0-9.\-]/i', '', $_SERVER['HTTP_HOST'] ?? 'site');
$SITE    = 'Сайт ' . $host;
$docroot = rtrim($_SERVER['DOCUMENT_ROOT'] ?? '.', '/');
$logdir  = dirname($docroot) . '/form_log';
if (!is_dir($logdir)) { @mkdir($logdir, 0750, true); }

$ip = $_SERVER['HTTP_X_REAL_IP'] ?? $_SERVER['REMOTE_ADDR'] ?? '0';

/* Ответ «принято», но письма нет: бот не получает сигнала о фильтрации. */
$silentOk = static function (string $why) use ($logdir, $ip): void {
    @file_put_contents($logdir . '/blocked.log', date('c') . ';' . $ip . ';' . $why . "\n",
        FILE_APPEND | LOCK_EX);
    echo json_encode(['ok' => true, 'mailed' => false, 'form' => '']);
    exit;
};

/* 1. honeypot */
foreach (['b1_hp', '_hp', '_gotcha', 'hypot_field'] as $hpk) {
    if (trim((string)($_POST[$hpk] ?? '')) !== '') { $silentOk('honeypot:' . $hpk); }
}

/* 2. таймер заполнения */
$ts = (int)($_POST['b1_ts'] ?? $_POST['_ts'] ?? 0);
if ($ts > 0 && (microtime(true) * 1000 - $ts) < 2500) { $silentOk('too-fast'); }

/* 3. Origin / Referer: браузер присылает хотя бы одно при POST */
$originOk = false;
foreach (['HTTP_ORIGIN', 'HTTP_REFERER'] as $hk) {
    $v = (string)($_SERVER[$hk] ?? '');
    if ($v === '') { continue; }
    $h = parse_url($v, PHP_URL_HOST);
    if (is_string($h) && strcasecmp($h, $host) === 0) { $originOk = true; break; }
}
if (!$originOk && empty($_SERVER['HTTP_ORIGIN']) && empty($_SERVER['HTTP_REFERER'])) {
    $silentOk('no-origin');
}

/* 4. маркеры сканеров: имена полей + значения + сырое тело */
$scanHits = [];
$clen = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
if ($clen > 100000) { $scanHits[] = 'len:' . $clen; }

$markers = ['NEXT_REDIRECT', 'child_process', '__proto__', '_prefix', 'atob(',
            'arguments[', 'base64_decode(', 'data:text/html', 'resolved_model', '$B1337'];
$haystack = implode("\n", array_map('strval', array_keys($_POST))) . "\n";
foreach ($_POST as $v) {
    $haystack .= (is_array($v) ? implode(' ', array_map('strval', $v)) : (string)$v) . "\n";
}
if ($clen <= 100000) {
    $haystack .= (string)@file_get_contents('php://input', false, null, 0, 100000);
}
foreach ($markers as $mk) {
    if (stripos($haystack, $mk) !== false) { $scanHits[] = $mk; }
}

/* 5. сбор полей */
$formname = '';
$fields   = [];
$skipKeys = ['b1_hp', '_hp', '_gotcha', 'hypot_field', 'b1_ts', '_ts', 'b1_page'];
foreach ($_POST as $k => $v) {
    $k = (string)$k;
    if (in_array($k, $skipKeys, true)) { continue; }
    if (strpos($k, 'formservices') === 0) { continue; }
    if (strlen($k) > 60) { $scanHits[] = 'longkey'; continue; }
    if (is_array($v)) { $v = implode('; ', array_map('strval', $v)); }
    $v = trim(strip_tags((string)$v));
    if ($v === '') { continue; }
    if (preg_match('/(?:^|-)formname$/', $k)) { $formname = $v; continue; }
    if (mb_strlen($v) > 2000) { $v = mb_substr($v, 0, 2000); }
    $fields[$k] = $v;
}

/* 6. отсев: маркеры сканера либо «мусорный» набор полей */
$knownRe = '/(?:^|[^a-z])(?:name|fio|familiya|phone|tel|telefon|mobile|mail|email|'
         . 'message|mess|comment|kommentariy|text|question|vopros|soobshchenie|'
         . 'your_[a-z]+|tovar|kolichestvo|budget|byudzhet|country|strana|sroki|'
         . 'trebovaniya[a-z\-]*|predpochteniya[a-z\-]*|anketa|price|cena|contacts|'
         . 'kontakty|service|usluga|category|kategoriya|messenger[a-z\-]*|'
         . 'kakoy\-tovar|usloviya|komanda|city|gorod|company|kompaniya|site|sayt|'
         . 'recaptcha_response|g-recaptcha-response|smart-token)(?:$|[^a-z])/i';
$hasMeaningful = false;
foreach (array_keys($fields) as $k) {
    if (preg_match($knownRe, (string)$k)) { $hasMeaningful = true; break; }
}
$isScan = $scanHits !== [];
$isJunk = !$hasMeaningful && count($fields) < 3;

if ($isScan || $isJunk) {
    $fp = @fopen($logdir . '/leads.csv', 'a');
    if ($fp) {
        @flock($fp, LOCK_EX);
        $tag = ' [SCAN:' . ($isScan ? implode('|', array_unique($scanHits)) : 'nofields') . ']';
        @fputcsv($fp, array_merge([date('c'), $ip, $formname . $tag], $fields), ';');
        @flock($fp, LOCK_UN);
        @fclose($fp);
    }
    $silentOk($isScan ? ('scan:' . implode('|', array_unique($scanHits))) : 'no-meaningful-fields');
}

/* 7. лимит по IP */
$rlf = $logdir . '/rl.json';
$now = time();
$rlDec = is_file($rlf) ? json_decode((string)@file_get_contents($rlf), true) : null;
$rl = is_array($rlDec) ? $rlDec : [];
$rl = array_values(array_filter($rl, static function ($e) use ($now) {
    return ($now - (int)(isset($e['ts']) ? $e['ts'] : 0)) < 86400;
}));
$perHour = 0;
$perDay  = 0;
foreach ($rl as $e) {
    if ((isset($e['ip']) ? $e['ip'] : '') !== $ip) { continue; }
    $perDay++;
    if (($now - (int)$e['ts']) < 3600) { $perHour++; }
}
if ($perHour >= 5 || $perDay >= 12) {
    http_response_code(429);
    echo json_encode(['ok' => false, 'error' => 'Too many requests']);
    exit;
}
$rl[] = ['ip' => $ip, 'ts' => $now];
@file_put_contents($rlf, json_encode($rl), LOCK_EX);

/* 8. опциональная капча (Yandex SmartCaptcha) */
$capFile = __DIR__ . '/form_captcha.php';
if (is_file($capFile)) {
    $cap = include $capFile;
    if (is_array($cap) && !empty($cap['secret'])) {
        $token = (string)($_POST['smart-token'] ?? $_POST['captcha_token'] ?? '');
        if ($token === '') { $silentOk('captcha-missing'); }
        $ctx = stream_context_create(['http' => [
            'method'  => 'POST',
            'timeout' => 5,
            'header'  => "Content-Type: application/x-www-form-urlencoded\r\n",
            'content' => http_build_query(['secret' => $cap['secret'], 'token' => $token, 'ip' => $ip]),
        ]]);
        $resp = @file_get_contents('https://smartcaptcha.yandexcloud.net/validate', false, $ctx);
        $j = $resp ? json_decode($resp, true) : null;
        if (!is_array($j) || ($j['status'] ?? '') !== 'ok') { $silentOk('captcha-failed'); }
    }
}

/* 9. лог и письмо */
$fp = @fopen($logdir . '/leads.csv', 'a');
if ($fp) {
    @flock($fp, LOCK_EX);
    @fputcsv($fp, array_merge([date('c'), $ip, $formname], $fields), ';');
    @flock($fp, LOCK_UN);
    @fclose($fp);
}

$from = 'noreply@' . $host;
$page = trim(strip_tags((string)($_POST['b1_page'] ?? '')));

$subjEnc = '=?UTF-8?B?' . base64_encode("[$host] Новая заявка — {$formname}") . '?=';
$body  = "Новая заявка с сайта: {$page}\n";
$body .= 'Дата: ' . date('d.m.Y H:i') . "\nIP: {$ip}\n";
$body .= 'Строка браузера: ' . substr(strip_tags((string)($_SERVER['HTTP_USER_AGENT'] ?? '')), 0, 200) . "\n\n";
foreach ($fields as $k => $v) {
    if (preg_match('/^uw_file_(\d+)$/', (string)$k)) { $k = 'Файл ' . substr((string)$k, 8) . ' (ссылка)'; }
    $body .= $k . ": " . $v . "\n";
}
$body .= "\n--\n" . $SITE;

$headers  = 'From: ' . $SITE . " <{$from}>\r\n";
$headers .= "Content-Type: text/plain; charset=UTF-8\r\n";
$headers .= "MIME-Version: 1.0\r\n";

$sent = @mail($TO, $subjEnc, $body, $headers, "-f{$from}");

echo json_encode(['ok' => true, 'mailed' => (bool)$sent, 'form' => $formname]);
