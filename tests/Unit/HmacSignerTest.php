<?php

declare(strict_types=1);

namespace MtlsGateway\Tests\Unit;

use MtlsGateway\HmacSigner;
use PHPUnit\Framework\TestCase;

class HmacSignerTest extends TestCase
{
    private HmacSigner $hmacSigner;
    private string $testSecret = 'test-secret-key';

    protected function setUp(): void
    {
        $this->hmacSigner = new HmacSigner($this->testSecret);
    }

    public function testConstructorThrowsExceptionForEmptySecret(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('HMAC secret cannot be empty');

        new HmacSigner('');
    }

    public function testConstructorThrowsExceptionForInvalidAlgorithm(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Unsupported HMAC algorithm: invalid-algo');

        new HmacSigner('secret', 'invalid-algo');
    }

    public function testGenerateSignatureProducesConsistentResults(): void
    {
        $payload = 'transaction_id=12345&amount=99.99&currency=USD';

        $signature1 = $this->hmacSigner->generateSignature($payload);
        $signature2 = $this->hmacSigner->generateSignature($payload);

        $this->assertEquals($signature1, $signature2);
        $this->assertNotEmpty($signature1);
        $this->assertIsString($signature1);
    }

    public function testGenerateSignatureProducesDifferentResultsForDifferentPayloads(): void
    {
        $payload1 = 'transaction_id=12345&amount=99.99&currency=USD';
        $payload2 = 'transaction_id=54321&amount=50.00&currency=EUR';

        $signature1 = $this->hmacSigner->generateSignature($payload1);
        $signature2 = $this->hmacSigner->generateSignature($payload2);

        $this->assertNotEquals($signature1, $signature2);
    }

    public function testVerifySignatureReturnsTrueForValidSignature(): void
    {
        $payload = 'transaction_id=12345&amount=99.99&currency=USD';
        $signature = $this->hmacSigner->generateSignature($payload);

        $this->assertTrue($this->hmacSigner->verifySignature($payload, $signature));
    }

    public function testVerifySignatureReturnsFalseForInvalidSignature(): void
    {
        $payload = 'transaction_id=12345&amount=99.99&currency=USD';
        $invalidSignature = 'invalid-signature';

        $this->assertFalse($this->hmacSigner->verifySignature($payload, $invalidSignature));
    }

    public function testVerifySignatureReturnsFalseForModifiedPayload(): void
    {
        $originalPayload = 'transaction_id=12345&amount=99.99&currency=USD';
        $modifiedPayload = 'transaction_id=12345&amount=199.99&currency=USD';
        $signature = $this->hmacSigner->generateSignature($originalPayload);

        $this->assertFalse($this->hmacSigner->verifySignature($modifiedPayload, $signature));
    }

    public function testGetAlgorithmReturnsCorrectAlgorithm(): void
    {
        $this->assertEquals('sha256', $this->hmacSigner->getAlgorithm());

        $customSigner = new HmacSigner('secret', 'sha512');
        $this->assertEquals('sha512', $customSigner->getAlgorithm());
    }

    public function testSignatureIsHexString(): void
    {
        $payload = 'test-payload';
        $signature = $this->hmacSigner->generateSignature($payload);

        // SHA256 produces 64 character hex string
        $this->assertEquals(64, strlen($signature));
        $this->assertMatchesRegularExpression('/^[a-f0-9]+$/', $signature);
    }

    /**
     * Test with known expected values (regression test)
     */
    public function testKnownSignatureValues(): void
    {
        $signer = new HmacSigner('my-secret-key');
        $payload = 'transaction_id=12345&amount=99.99&currency=USD';

        // This is the expected signature for the given payload and secret
        $expectedSignature = hash_hmac('sha256', $payload, 'my-secret-key');
        $actualSignature = $signer->generateSignature($payload);

        $this->assertEquals($expectedSignature, $actualSignature);
    }
}
