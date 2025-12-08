<?php

namespace Owlympus\GpayTokenDecrypt\Model;

readonly class RootSigningKeys
{
    public function __construct(
        /** @var RootSigningKey[] $keys */
        private array $keys,
    ) {
    }

    /** @return RootSigningKey[] */
    public function getKeys(): array
    {
        return $this->keys;
    }
}