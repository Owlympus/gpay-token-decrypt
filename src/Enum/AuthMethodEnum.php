<?php

namespace Owlympus\GpayTokenDecrypt\Enum;

enum AuthMethodEnum: string
{
    case CRYPTOGRAM_3DS = 'CRYPTOGRAM_3DS';
    case PAN_ONLY = 'PAN_ONLY';
}
