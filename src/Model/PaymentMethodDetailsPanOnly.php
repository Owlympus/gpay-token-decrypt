<?php

namespace Owlympus\GpayTokenDecrypt\Model;

use Owlympus\GpayTokenDecrypt\Enum\AuthMethodEnum;

readonly class PaymentMethodDetailsPanOnly extends AbstractPaymentMethodDetails
{
    public function __construct(
        string $pan,
        int $expirationMonth,
        int $expirationYear
    ) {
        parent::__construct(
            authMethod: AuthMethodEnum::PAN_ONLY,
            pan: $pan,
            expirationMonth: $expirationMonth,
            expirationYear: $expirationYear,
        );
    }
}