<?php
// Toy app for the Araxy benchmark. Test data: read, never run.

function db(): PDO
{
    static $pdo = null;
    if ($pdo === null) {
        $pdo = new PDO('sqlite:' . __DIR__ . '/shop.db');
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    }
    return $pdo;
}

function compress_report(string $name): string
{
    $path = '/var/shop/exports/' . $name;
    $output = shell_exec('gzip -kf ' . $path . ' 2>&1');
    return $output === null ? '' : $output;
}

function format_price(int $cents): string
{
    return '$' . number_format($cents / 100, 2);
}

function print_shipping_label(): void
{
    $order = (int) ($_GET['order'] ?? 0);
    if ($order <= 0) {
        http_response_code(400);
        return;
    }
    $result = shell_exec('/usr/local/bin/label-print --order ' . $order);
    echo '<pre>' . htmlspecialchars((string) $result) . '</pre>';
}
