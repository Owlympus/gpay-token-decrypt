<?php

namespace Owlympus\GpayTokenDecrypt\Enum;

enum PaymentMethodEnum: string
{
    case CARD = 'CARD';
    case TOKEN = 'TOKEN';
}
