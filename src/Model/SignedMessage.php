<?php

namespace Owlympus\GpayTokenDecrypt\Model;

readonly class SignedMessage
{
    public function __construct(
        private string $encryptedMessage,
        private string $ephemeralPublicKey,
        private string $tag,
    ) {
    }

    public function getEncryptedMessage(): string
    {
        return $this->encryptedMessage;
    }

    public function getEphemeralPublicKey(): string
    {
        return $this->ephemeralPublicKey;
    }

    public function getTag(): string
    {
        return $this->tag;
    }
}