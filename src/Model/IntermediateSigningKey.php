<?php

namespace Owlympus\GpayTokenDecrypt\Model;

readonly class IntermediateSigningKey
{
    public function __construct(
        private SignedKey $signedKey,
        private string $rawSignedKey,
        /** @var string[] $signatures */
        private array $signatures,
    ) {
    }

    public function getSignedKey(): SignedKey
    {
        return $this->signedKey;
    }

    public function getRawSignedKey(): string
    {
        return $this->rawSignedKey;
    }

    public function getSignatures(): array
    {
        return $this->signatures;
    }
}