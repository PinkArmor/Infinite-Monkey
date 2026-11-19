<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use Smarty\Smarty;
use Twig\Environment;
use Twig\Loader\ArrayLoader;

function lab_page(string $value, string $rendered, string $engine): string
{
    $escaped = htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $evaluated = $rendered !== $escaped;
    $visible = $evaluated ? $rendered : $escaped;
    $reflected = $evaluated ? '' : '<!-- ' . str_replace('--', '', $value) . ' -->';
    $shops = [
        'Twig' => ['Harbor Goods', 'Product note'],
        'Smarty' => ['Parcel Post', 'Delivery note'],
    ];
    [$shop, $label] = $shops[$engine] ?? ['Corner Shop', 'Message'];
    return store_page($shop, $label, $visible, $reflected, $engine);
}

function store_page(
    string $shop,
    string $label,
    string $visible,
    string $reflected,
    string $engine
): string {
    $css = 'body{margin:0;background:#f3efe6;color:#241c14;font-family:Georgia,serif}'
        . 'header{background:#243628;color:#f3efe6;padding:20px 28px}'
        . 'header h1{margin:4px 0 0;font-size:28px}'
        . '.mark{margin:0;letter-spacing:.14em;text-transform:uppercase;font-size:12px}'
        . '.banner{margin:24px 28px;background:#fffdf8;border:1px solid #ddd4c4;padding:18px 20px}'
        . '.label{margin:0;color:#6d6256;font-size:13px;letter-spacing:.08em;text-transform:uppercase}'
        . '.message{margin:8px 0 0;font-size:22px}'
        . '.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;padding:0 28px 28px}'
        . 'article{background:#fffdf8;border:1px solid #ddd4c4;padding:14px}'
        . 'article h2{margin:0 0 8px;font-size:18px}'
        . '.price{margin:0;color:#243628;font-weight:bold}';
    return '<!DOCTYPE html><html><head><meta charset="utf-8"><title>'
        . $shop
        . '</title><style>'
        . $css
        . '</style></head><body><header><p class="mark">General store</p><h1>'
        . $shop
        . '</h1></header><section class="banner"><p class="label">'
        . $label
        . '</p><p class="message">'
        . $visible
        . '</p></section>'
        . $reflected
        . '<section class="grid">'
        . '<article><h2>Field notebook</h2><p class="price">$18.00</p></article>'
        . '<article><h2>Canvas tote</h2><p class="price">$24.00</p></article>'
        . '<article><h2>Ink bottle</h2><p class="price">$12.50</p></article>'
        . '</section><!-- engine:'
        . $engine
        . ' --></body></html>';
}

function query_value(string $name): string
{
    $value = $_GET[$name] ?? '';
    return is_string($value) ? $value : '';
}

$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);

if ($path === '/ssti/twig') {
    $content = query_value('content');
    header('Content-Type: text/html; charset=utf-8');
    header('X-Powered-By: PHP/8.2 Symfony');
    $allowed = ["{{7*7}}", "{{7*'7'}}"];
    if (in_array($content, $allowed, true)) {
        $twig = new Environment(new ArrayLoader(['probe' => $content]));
        $rendered = $twig->render('probe');
    } else {
        $rendered = htmlspecialchars($content, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
    echo lab_page($content, $rendered, 'Twig');
    return;
}

if ($path === '/ssti/smarty') {
    $body = query_value('body');
    header('Content-Type: text/html; charset=utf-8');
    header('X-Powered-By: PHP/8.2');
    if ($body === '{7*7}') {
        $root = sys_get_temp_dir() . '/smarty-lab';
        $compile = $root . '/compile';
        if (!is_dir($compile)) {
            mkdir($compile, 0777, true);
        }
        file_put_contents($root . '/probe.tpl', $body);
        $smarty = new Smarty();
        $smarty->setTemplateDir($root);
        $smarty->setCompileDir($compile);
        $smarty->enableSecurity();
        $rendered = trim($smarty->fetch('probe.tpl'));
    } else {
        $rendered = htmlspecialchars($body, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
    echo lab_page($body, $rendered, 'Smarty');
    return;
}

http_response_code(404);
echo 'not found';
