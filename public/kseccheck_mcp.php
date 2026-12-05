<?php
/**
 * Kurage Security Check（kseccheck）— MCP サーバー（手元の PC に置くブリッジ・1ファイル・依存ライブラリなし・2026-12-05）。
 *
 * サーバーに置いた kseccheck.php の AI の窓口（?api=mcp）を、HTTPS 越しに Claude Code / Claude Desktop / Codex などの AI につなぐ。
 * AI は読むだけ：保存してある診断の一覧（URL・日時・点数・重大／警告／改善余地の件数）と、1件の結果（直すこと・その根拠・直し方・見えた情報）。
 * 新しく診断する・消す口は無い。呼び出しはサーバーの ksc_data/api_log.jsonl に残る。
 *
 * サーバー側の準備: kseccheck_config.php に合言葉を入れる（未定義・空なら窓口は閉じている）
 *   define('KSC_API_TOKEN', '（php -r "echo bin2hex(random_bytes(32));" で作った文字列）');
 *
 * 手元の PC での登録（Claude Code）:
 *   claude mcp add kseccheck \
 *     -e KSC_URL=https://example.co.jp/check/kseccheck.php \
 *     -e KSC_TOKEN=（サーバーに入れた合言葉） \
 *     -- php /path/to/kseccheck_mcp.php
 *
 * AI の名前を記録に残すとき: KSC_AGENT=Claude
 * プロトコル: MCP stdio transport（JSON-RPC 2.0・1行1メッセージ）。
 */
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

$URL = (getenv('KSC_URL') ? getenv('KSC_URL') : '');
$TOKEN = (getenv('KSC_TOKEN') ? getenv('KSC_TOKEN') : '');
$AGENT = (getenv('KSC_AGENT') ? getenv('KSC_AGENT') : 'AI');

if ($URL === '' || $TOKEN === '') {
    fwrite(STDERR, "KSC_URL と KSC_TOKEN を環境変数で渡してください。\n例: claude mcp add kseccheck -e KSC_URL=https://example.co.jp/check/kseccheck.php -e KSC_TOKEN=xxxx -- php " . __FILE__ . "\n");
    exit(1);
}
if (stripos($URL, 'https://') !== 0 && stripos($URL, 'http://127.0.0.1') !== 0 && stripos($URL, 'http://localhost') !== 0) {
    fwrite(STDERR, "KSC_URL は https:// で指定してください（合言葉が平文で流れるため）。\n");
    exit(1);
}

function ksc_bridge_api($cmd, $args)
{
    $ch = curl_init($GLOBALS['URL'] . (strpos($GLOBALS['URL'], '?') === false ? '?' : '&') . 'api=mcp');
    curl_setopt_array($ch, array(
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => json_encode(array('cmd' => $cmd, 'args' => $args ? $args : new stdClass(), 'agent' => $GLOBALS['AGENT']), JSON_UNESCAPED_UNICODE),
        CURLOPT_HTTPHEADER => array('Content-Type: application/json', 'X-KSC-Token: ' . $GLOBALS['TOKEN']),
        CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 30, CURLOPT_CONNECTTIMEOUT => 10, CURLOPT_FOLLOWLOCATION => false,
    ));
    $body = curl_exec($ch); $err = curl_error($ch); $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    if ($body === false) { return array(false, 'サーバーにつながりません: ' . $err); }
    $j = json_decode((string)$body, true);
    if (!is_array($j)) { return array(false, 'API の応答が JSON ではありません（HTTP ' . $code . '）。KSC_URL が kseccheck.php を指しているか、設定に KSC_API_TOKEN があるかを確かめてください。'); }
    if (empty($j['ok'])) { return array(false, isset($j['error']) ? (string)$j['error'] : 'エラー（HTTP ' . $code . '）'); }
    return array(true, json_encode($j['result'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT));
}

function ksc_schema_($props, $req = array()) { return array('type' => 'object', 'properties' => $props ? $props : new stdClass(), 'required' => $req); }
$TOOLS = array(
    array('name' => 'sec_results', 'description' => '保存してある診断の一覧（新しい順）。URL・日時・点数（100点満点）と評価・重大／警告／改善余地の件数・番号（token）。結果は設定の日数（既定30日）で消える。',
        'inputSchema' => ksc_schema_(array('host' => array('type' => 'string', 'description' => 'URL に含む文字で絞る（例 example.co.jp）'), 'limit' => array('type' => 'integer', 'description' => '件数（既定30・最大200）')))),
    array('name' => 'sec_result', 'description' => '診断1件の結果。直すこと（重い順・重大／警告／改善余地・分野・根拠・直し方）と、見えた情報（証明書の期限・使っている部品の版など）。',
        'inputSchema' => ksc_schema_(array('token' => array('type' => 'string', 'description' => '診断の番号（sec_results の token）')), array('token'))),
);
$MAP = array('sec_results' => 'results', 'sec_result' => 'result');

function ksc_reply($id, $result) { fwrite(STDOUT, json_encode(array('jsonrpc' => '2.0', 'id' => $id, 'result' => $result), JSON_UNESCAPED_UNICODE) . "\n"); fflush(STDOUT); }
function ksc_reply_err($id, $code, $msg) { fwrite(STDOUT, json_encode(array('jsonrpc' => '2.0', 'id' => $id, 'error' => array('code' => $code, 'message' => $msg)), JSON_UNESCAPED_UNICODE) . "\n"); fflush(STDOUT); }

while (($line = fgets(STDIN)) !== false) {
    $line = trim($line);
    if ($line === '') { continue; }
    $m = json_decode($line, true);
    if (!is_array($m)) { ksc_reply_err(null, -32700, 'Parse error'); continue; }
    $id = isset($m['id']) ? $m['id'] : null;
    $method = isset($m['method']) ? (string)$m['method'] : '';
    if ($id === null) { continue; }
    switch ($method) {
        case 'initialize':
            ksc_reply($id, array('protocolVersion' => isset($m['params']['protocolVersion']) ? (string)$m['params']['protocolVersion'] : '2025-06-18', 'capabilities' => array('tools' => new stdClass()),
                'serverInfo' => array('name' => 'kseccheck', 'version' => '1.0.0'),
                'instructions' => 'Kurage Security Check（ホームページの外から見える守りの診断）の結果を読むだけの窓口です。診断の結果を読んで、直す順番と作業の手順を考える、お客様への説明の文を作る、といった使い方をします。新しく診断する・消すことはできません。呼び出しはサーバーに記録されます。'));
            break;
        case 'ping': ksc_reply($id, array()); break;
        case 'tools/list': ksc_reply($id, array('tools' => $TOOLS)); break;
        case 'tools/call':
            $name = isset($m['params']['name']) ? (string)$m['params']['name'] : '';
            $args = isset($m['params']['arguments']) ? (array)$m['params']['arguments'] : array();
            if (!isset($MAP[$name])) { ksc_reply($id, array('content' => array(array('type' => 'text', 'text' => 'この道具は使えません: ' . $name)), 'isError' => true)); break; }
            list($ok, $text) = ksc_bridge_api($MAP[$name], $args);
            ksc_reply($id, array('content' => array(array('type' => 'text', 'text' => $text)), 'isError' => !$ok));
            break;
        default: ksc_reply_err($id, -32601, 'Method not found: ' . $method);
    }
}
