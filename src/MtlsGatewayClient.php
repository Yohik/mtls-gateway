<?php

declare(strict_types=1);

namespace MtlsGateway;

use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;
use GuzzleHttp\Exception\RequestException;
use MtlsGateway\Exception\ConfigurationException;
use MtlsGateway\Exception\GatewayException;
use MtlsGateway\Exception\InvalidResponseException;
use Psr\Http\Message\ResponseInterface;

class MtlsGatewayClient
{
    private Client $httpClient;
    private HmacSigner $hmacSigner;
    private array $config;

    public function __construct(array $config = [])
    {
        $this->config = $this->validateConfig($config);
        $this->hmacSigner = new HmacSigner($this->config['hmac_secret']);
        $this->httpClient = $this->createHttpClient();
    }

    /**
     * Send a GET request to the API endpoint with mTLS and HMAC signature
     *
     * @param string $endpoint The API endpoint URL
     * @param array $data The payload data
     * @return ResponseInterface
     * @throws GatewayException
     * @throws InvalidResponseException
     */
    public function sendRequest(string $endpoint, array $data): ResponseInterface
    {
        try {
            // Build query string for GET request
            $queryString = http_build_query($data);
            $fullUrl = $endpoint . '?' . $queryString;

            // Generate HMAC signature
            $signature = $this->hmacSigner->generateSignature($queryString);

            // Prepare headers
            $headers = [
                'X-Signature' => $signature,
                'User-Agent' => 'mTLS-Gateway-Client/1.0',
                'Accept' => 'application/json',
            ];

            // Send the request
            $response = $this->httpClient->request('GET', $fullUrl, [
                'headers' => $headers,
                'timeout' => $this->config['timeout'] ?? 30,
            ]);

            // Validate response status code
            $statusCode = $response->getStatusCode();
            if ($statusCode < 200 || $statusCode >= 300) {
                throw new InvalidResponseException(
                    sprintf('Unexpected HTTP status code: %d', $statusCode),
                    $statusCode
                );
            }

            return $response;
        } catch (RequestException $e) {
            throw new GatewayException(
                'HTTP request failed: ' . $e->getMessage(),
                $e->getCode(),
                $e
            );
        } catch (GuzzleException $e) {
            throw new GatewayException(
                'Request error: ' . $e->getMessage(),
                $e->getCode(),
                $e
            );
        }
    }

    /**
     * Validate configuration parameters
     *
     * @param array $config
     * @return array
     * @throws ConfigurationException
     */
    private function validateConfig(array $config): array
    {
        $required = ['client_cert', 'client_key', 'hmac_secret'];

        foreach ($required as $key) {
            if (!isset($config[$key]) || empty($config[$key])) {
                throw new ConfigurationException("Missing required configuration: {$key}");
            }
        }

        // Validate certificate files exist
        if (!file_exists($config['client_cert'])) {
            throw new ConfigurationException("Client certificate file not found: {$config['client_cert']}");
        }

        if (!file_exists($config['client_key'])) {
            throw new ConfigurationException("Client key file not found: {$config['client_key']}");
        }

        return $config;
    }

    /**
     * Create HTTP client with mTLS configuration
     *
     * @return Client
     */
    private function createHttpClient(): Client
    {
        $options = [
            'cert' => [$this->config['client_cert'], $this->config['client_key_password'] ?? ''],
            'ssl_key' => [$this->config['client_key'], $this->config['client_key_password'] ?? ''],
            'verify' => $this->config['verify_ssl'] ?? true,
            'http_errors' => false,
        ];

        if (isset($this->config['ca_bundle'])) {
            $options['verify'] = $this->config['ca_bundle'];
        }

        return new Client($options);
    }
}
