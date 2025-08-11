<?php

declare(strict_types=1);

namespace MtlsGateway;

class HmacSigner
{
    private string $secret;
    private string $algorithm;

    public function __construct(string $secret, string $algorithm = 'sha256')
    {
        if (empty($secret)) {
            throw new \InvalidArgumentException('HMAC secret cannot be empty');
        }

        if (!in_array($algorithm, hash_algos(), true)) {
            throw new \InvalidArgumentException("Unsupported HMAC algorithm: {$algorithm}");
        }

        $this->secret = $secret;
        $this->algorithm = $algorithm;
    }

    /**
     * Generate HMAC signature for the given payload
     *
     * @param string $payload The payload to sign
     * @return string The HMAC signature
     */
    public function generateSignature(string $payload): string
    {
        return hash_hmac($this->algorithm, $payload, $this->secret);
    }

    /**
     * Verify HMAC signature
     *
     * @param string $payload The original payload
     * @param string $signature The signature to verify
     * @return bool True if signature is valid
     */
    public function verifySignature(string $payload, string $signature): bool
    {
        $expectedSignature = $this->generateSignature($payload);
        return hash_equals($expectedSignature, $signature);
    }

    /**
     * Get the algorithm being used
     *
     * @return string
     */
    public function getAlgorithm(): string
    {
        return $this->algorithm;
    }
}
