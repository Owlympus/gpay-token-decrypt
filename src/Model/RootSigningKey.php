<?php

namespace Owlympus\GpayTokenDecrypt\Model;

use Owlympus\GpayTokenDecrypt\Enum\ProtocolVersionEnum;

readonly class RootSigningKey
{
    public function __construct(
        private string              $keyValue,
        private ProtocolVersionEnum $protocolVersion,
        private ?string             $keyExpiration = null,
    ) {
    }

    public function getKeyValue(): string
    {
        return $this->keyValue;
    }

    public function getProtocolVersion(): ProtocolVersionEnum
    {
        return $this->protocolVersion;
    }

    public function getKeyExpiration(): ?string
    {
        return $this->keyExpiration;
    }
}