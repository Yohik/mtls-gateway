<?php

declare(strict_types=1);

namespace MtlsGateway\Tests\Integration;

use MtlsGateway\ConfigLoader;
use MtlsGateway\Exception\ConfigurationException;
use MtlsGateway\Exception\GatewayException;
use MtlsGateway\MtlsGatewayClient;
use PHPUnit\Framework\TestCase;

class MtlsGatewayClientTest extends TestCase
{
    private MtlsGatewayClient $client;

    private array $testConfig;

    private const string API_ENDPOINT = 'https://client.badssl.com';

    protected function setUp(): void
    {
        // Load configuration from .env file
        try {
            $this->testConfig = ConfigLoader::loadFromEnv(__DIR__ . '/../../');
            $this->client = new MtlsGatewayClient($this->testConfig);
        } catch (ConfigurationException $e) {
            $this->markTestSkipped('Configuration not available: ' . $e->getMessage());
        }
    }

    public function testConfigurationValidation(): void
    {
        $this->expectException(ConfigurationException::class);

        new MtlsGatewayClient([
            'client_cert' => '',
            'client_key' => '',
            'hmac_secret' => ''
        ]);
    }

    public function testMissingCertificateFile(): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('Client certificate file not found');

        new MtlsGatewayClient([
            'client_cert' => '/nonexistent/cert.pem',
            'client_key' => '/nonexistent/key.pem',
            'hmac_secret' => 'secret'
        ]);
    }

    /**
     * Integration test with BadSSL (requires real certificates in .env)
     *
     * To run this test:
     * 1. Download certificates from https://badssl.com/download/
     * 2. Set up .env file with proper paths
     * 3. Run the test
     */
    public function testRealMtlsRequest(): void
    {
        $endpoint = self::API_ENDPOINT;
        $testData = [
            'transaction_id' => '12345',
            'amount' => '99.99',
            'currency' => 'USD'
        ];

        $response = $this->client->sendRequest($endpoint, $testData);

        // Verify we got a successful response
        $this->assertGreaterThanOrEqual(200, $response->getStatusCode());
        $this->assertLessThan(300, $response->getStatusCode());

        // Verify response has content
        $this->assertNotEmpty($response->getBody()->getContents());
    }

    /**
     * Test with mock/invalid endpoint to verify error handling
     */
    public function testInvalidEndpointHandling(): void
    {
        $this->expectException(GatewayException::class);

        $invalidEndpoint = 'https://nonexistent-domain-12345.example';
        $testData = ['test' => 'data'];

        $this->client->sendRequest($invalidEndpoint, $testData);
    }

    /**
     * Test request with empty data
     */
    public function testRequestWithEmptyData(): void
    {
        $endpoint = self::API_ENDPOINT;
        $emptyData = [];

        $response = $this->client->sendRequest($endpoint, $emptyData);
        $this->assertGreaterThanOrEqual(200, $response->getStatusCode());
    }

    /**
     * Test request with special characters in data
     */
    public function testRequestWithSpecialCharacters(): void
    {
        $endpoint = self::API_ENDPOINT;
        $testData = [
            'special_chars' => 'test@domain.com',
            'unicode' => 'café',
            'encoded' => 'a%20space'
        ];

        $response = $this->client->sendRequest($endpoint, $testData);
        $this->assertGreaterThanOrEqual(200, $response->getStatusCode());
    }
}
