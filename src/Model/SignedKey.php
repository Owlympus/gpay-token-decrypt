<?php

namespace Owlympus\GpayTokenDecrypt\Model;

readonly class SignedKey
{
    public function __construct(
        private string $keyExpiration,
        private string $keyValue,
    ) {
    }

    public function getKeyExpiration(): string
    {
        return $this->keyExpiration;
    }

    public function getKeyValue(): string
    {
        return $this->keyValue;
    }
}