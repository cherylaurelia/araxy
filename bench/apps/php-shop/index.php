<?php
// Toy app for the Araxy benchmark. Test data: read, never run.

require_once __DIR__ . '/lib.php';

function show_product(): void
{
    $stmt = db()->prepare('SELECT name, price, description FROM products WHERE id = ?');
    $stmt->execute([$_GET['id'] ?? '']);
    $product = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$product) {
        http_response_code(404);
        return;
    }
    echo '<h1>' . htmlspecialchars($product['name']) . '</h1>';
    echo '<p>' . format_price((int) $product['price']) . '</p>';
}

function render_page(): void
{
    $page = $_GET['page'] ?? 'home';
    include __DIR__ . '/pages/' . $page . '.php';
}

function restore_cart(): array
{
    if (empty($_COOKIE['cart'])) {
        return [];
    }
    $raw = base64_decode($_COOKIE['cart']);
    $cart = unserialize($raw);
    return is_array($cart) ? $cart : [];
}

function post_review(): void
{
    $comment = trim($_POST['comment'] ?? '');
    echo '<blockquote>' . htmlspecialchars($comment, ENT_QUOTES, 'UTF-8') . '</blockquote>';
}

function list_category(): void
{
    $category = $_GET['category'] ?? 'all';
    $rows = db()->query("SELECT id, name, price FROM products WHERE category = '$category' ORDER BY name");
    echo '<ul>';
    foreach ($rows as $row) {
        echo '<li>' . htmlspecialchars($row['name']) . ' ' . format_price((int) $row['price']) . '</li>';
    }
    echo '</ul>';
}

function apply_theme(): void
{
    $theme = $_COOKIE['theme'] ?? 'light';
    if (!in_array($theme, ['light', 'dark'], true)) {
        $theme = 'light';
    }
    include __DIR__ . '/themes/' . $theme . '.php';
}

function show_search_header(): void
{
    $term = $_GET['q'] ?? '';
    echo '<h2>Results for ' . $term . '</h2>';
}

function export_orders(): void
{
    $report = $_POST['report'] ?? '';
    echo '<pre>' . htmlspecialchars(compress_report($report)) . '</pre>';
}

apply_theme();
$cart = restore_cart();

switch ($_GET['action'] ?? 'page') {
    case 'product':
        show_product();
        break;
    case 'category':
        list_category();
        break;
    case 'search':
        show_search_header();
        break;
    case 'review':
        post_review();
        break;
    case 'label':
        print_shipping_label();
        break;
    case 'export':
        export_orders();
        break;
    default:
        render_page();
}
