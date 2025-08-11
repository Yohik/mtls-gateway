<?php

declare(strict_types=1);

namespace MtlsGateway;

use Dotenv\Dotenv;
use MtlsGateway\Exception\ConfigurationException;

class ConfigLoader
{
    /**
     * Load configuration from .env file
     *
     * @param string $path Path to directory containing .env file
     * @return array Configuration array
     * @throws ConfigurationException
     */
    public static function loadFromEnv(string $path = __DIR__ . '/../'): array
    {
        try {
            $dotenv = Dotenv::createImmutable($path);
            $dotenv->load();
        } catch (\Exception $e) {
            throw new ConfigurationException('Failed to load .env file: ' . $e->getMessage(), 0, $e);
        }

        return [
            'client_cert' => $_ENV['CLIENT_CERT_PATH'] ?? '',
            'client_key' => $_ENV['CLIENT_KEY_PATH'] ?? '',
            'client_key_password' => $_ENV['CLIENT_KEY_PASSWORD'] ?? '',
            'hmac_secret' => $_ENV['HMAC_SECRET'] ?? '',
            'ca_bundle' => $_ENV['CA_BUNDLE_PATH'] ?? null,
            'verify_ssl' => filter_var($_ENV['VERIFY_SSL'] ?? 'true', FILTER_VALIDATE_BOOLEAN),
            'timeout' => (int) ($_ENV['REQUEST_TIMEOUT'] ?? 30),
        ];
    }

    /**
     * Create MtlsGatewayClient with configuration from .env file
     *
     * @param string $envPath Path to directory containing .env file
     * @return MtlsGatewayClient
     * @throws ConfigurationException
     */
    public static function createClientFromEnv(string $envPath = __DIR__ . '/../'): MtlsGatewayClient
    {
        $config = self::loadFromEnv($envPath);
        return new MtlsGatewayClient($config);
    }
}
