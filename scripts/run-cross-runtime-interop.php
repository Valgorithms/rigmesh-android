<?php

declare(strict_types=1);

/**
 * Live cross-runtime interop server for Rigmesh Kotlin/Android <-> PHP 8.6 verification.
 *
 * Starts a loopback NetworkServer with TCP + outer TLS 1.3 (PublicWifi 256B padding),
 * a loopback echo target, and an InMemoryTunAdapter VPN exit that echoes allowed public
 * IPv4 packets back and drops SSRF packets (169.254.169.254).
 *
 * Prints a single JSON line with ephemeral ports & test-only Ed25519 keys to stdout, then runs
 * until stdin closes or SIGINT/SIGTERM/timeout is reached.
 */

$rigmeshNetworkDir = $argv[1] ?? getenv('RIGMESH_NETWORK_DIR') ?: '';
if ($rigmeshNetworkDir === '' || !is_file($rigmeshNetworkDir . '/vendor/autoload.php')) {
    fwrite(STDERR, "Usage: php scripts/run-cross-runtime-interop.php <path-to-rigmesh-network>\n");
    exit(1);
}

require $rigmeshNetworkDir . '/vendor/autoload.php';

use React\EventLoop\StreamSelectLoop;
use React\Socket\ConnectionInterface;
use React\Socket\SocketServer;
use Valgorithms\Rigmesh\Network\NetworkServer;
use Valgorithms\Rigmesh\Network\Vpn\InMemoryTunAdapter;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;
use Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;

$loop = new StreamSelectLoop();

$echo = new SocketServer('127.0.0.1:0', [], $loop);
$echoPort = (int) parse_url((string) $echo->getAddress(), PHP_URL_PORT);
$echo->on('connection', static function (ConnectionInterface $conn): void {
    $conn->on('data', static function (string $chunk) use ($conn): void {
        $conn->write($chunk);
    });
});

$serverId = DeviceIdentity::generate();
$clientSeed = random_bytes(SODIUM_CRYPTO_SIGN_SEEDBYTES);
$clientKp = sodium_crypto_sign_seed_keypair($clientSeed);
$clientPub = sodium_crypto_sign_publickey($clientKp);

$trustStore = new TrustStore();
$trustStore->trust($clientPub, 'kotlin-interop-client', [
    CapabilityScope::NetObserve,
    CapabilityScope::NetTunnelLoopback,
    CapabilityScope::NetVpnExit,
]);

$policy = new SharePolicy(
    networkEnabled: true,
    enabledScopes: [
        CapabilityScope::NetObserve,
        CapabilityScope::NetTunnelLoopback,
        CapabilityScope::NetVpnExit,
    ],
    allowedTunnelPorts: [$echoPort],
    allowInternetProxy: true,
    allowVpnExit: true,
    allowedProxyPorts: [80, 443],
);

$serverTun = new InMemoryTunAdapter();
$serverTun->open('rigmesh-interop0', 1420);

$server = new NetworkServer(
    identity: $serverId,
    trustStore: $trustStore,
    policy: $policy,
    loop: $loop,
    defaultProfile: TrafficProfile::PublicWifi,
);
$server->attachTunAdapter($serverTun);
$tcpAddr = $server->listen('127.0.0.1:0');
$tlsAddr = $server->listenTls('127.0.0.1:0');
$server->registerRoute('echo', 'Interop Echo', NetworkRouteKind::Loopback, '127.0.0.1', $echoPort);

// Periodically echo allowed packets written to serverTun back as downlink VPN replies.
$loop->addPeriodicTimer(0.02, static function () use ($serverTun): void {
    foreach ($serverTun->drainWrittenPackets() as $pkt) {
        $serverTun->injectOutboundPacket($pkt);
    }
});

// Safety timeout so CI can never hang forever (Gradle compile can exceed 60s on cold runners).
$loop->addTimer(300.0, static function () use ($loop, $server, $echo): void {
    $server->close();
    $echo->close();
    $loop->stop();
});

// Stop cleanly when parent closes stdin.
$stdin = STDIN;
if (is_resource($stdin) && DIRECTORY_SEPARATOR !== '\\') {
    stream_set_blocking($stdin, false);
    $loop->addReadStream($stdin, static function ($stream) use ($loop, $server, $echo): void {
        $data = fread($stream, 64);
        if ($data === '' || $data === false) {
            $loop->removeReadStream($stream);
            $server->close();
            $echo->close();
            $loop->stop();
        }
    });
}

$info = [
    'tcp_port' => (int) parse_url($tcpAddr, PHP_URL_PORT),
    'tls_port' => (int) parse_url($tlsAddr, PHP_URL_PORT),
    'echo_port' => $echoPort,
    'server_pub_b64' => base64_encode($serverId->publicKey),
    'client_seed_b64' => base64_encode($clientSeed),
    'client_pub_b64' => base64_encode($clientPub),
];
fwrite(STDOUT, json_encode($info, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES) . "\n");
fflush(STDOUT);

$loop->run();
