<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Service;

use Magento\Sales\Model\Order;
use Magento\Sales\Model\Order\Address;

/**
 * What "Flag for Fraud" can offer for an order. The admin form shows these values once; the
 * save recomputes them from the order by key, so no plain value is posted back or stored.
 */
class OrderCandidates
{
    /**
     * @return array<string, array{type: string, canonical: string, source: string}> keyed "type:source"
     */
    public function forOrder(Order $order): array
    {
        $candidates = [];
        $seen = [];
        foreach (['billing' => $order->getBillingAddress(), 'shipping' => $order->getShippingAddress()] as $source => $address) {
            if (!$address instanceof Address) {
                continue;
            }
            $values = SignatureValues::fromAddress([
                'email' => $order->getCustomerEmail() ?: $address->getEmail(),
                'firstname' => $address->getFirstname(),
                'lastname' => $address->getLastname(),
                'street' => $address->getStreet(),
                'postcode' => $address->getPostcode(),
                'country_id' => $address->getCountryId(),
                'telephone' => $address->getTelephone(),
            ]);
            foreach ($values as $type => $canonical) {
                if (isset($seen[$type . '|' . $canonical])) {
                    continue;
                }
                $seen[$type . '|' . $canonical] = true;
                $candidates[$type . ':' . $source] = ['type' => $type, 'canonical' => $canonical, 'source' => $source];
            }
        }
        return $candidates;
    }
}
