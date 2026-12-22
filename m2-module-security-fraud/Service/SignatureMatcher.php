<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Service;

use Magento\Quote\Api\CartRepositoryInterface;
use Magento\Quote\Model\Quote;
use Magento\Quote\Model\Quote\Address;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityFraud\Model\AttemptRecord;
use SamJUK\SecurityFraud\Model\Config;
use SamJUK\SecurityFraud\Model\ResourceModel\Signature;

/**
 * Hashes the email domain, the billing and shipping addresses, phones and names of a cart the
 * same way the admin did when flagging, and looks them up in one query.
 */
class SignatureMatcher
{
    public const EVENT = 'fraud.signature.match';
    private const ALERT_TTL = 3600;

    public function __construct(
        private readonly Config $config,
        private readonly Signature $signatures,
        private readonly SignatureValues $values,
        private readonly CartRepositoryInterface $quotes,
        private readonly AlertThrottle $throttle,
        private readonly Trips $trips,
        private readonly EventLogger $events
    ) {
    }

    /**
     * @return string|null the refusal reason in block mode, null otherwise
     */
    public function check(AttemptRecord $attempt): ?string
    {
        $mode = $this->config->getSignaturesMode();
        if ($mode === Config::MODE_OFF || $attempt->quoteId === null) {
            return null;
        }
        $quote = $this->quotes->get($attempt->quoteId);
        if (!$quote instanceof Quote) {
            return null;
        }
        $hmacs = $this->hmacs($quote);
        $matches = $this->signatures->activeMatches(array_keys($hmacs), $attempt->createdAt);
        if ($matches === []) {
            return null;
        }

        $types = array_values(array_unique(array_column($matches, 'type')));
        $ids = array_map('intval', array_column($matches, 'signature_id'));
        $blocked = $mode === Config::MODE_BLOCK;
        $this->trips->record(Trips::QUOTE, (string) $attempt->quoteId, self::EVENT, $attempt->createdAt, $this->config->getHoldLookback());

        $claim = self::EVENT . '.' . $attempt->quoteId . '.' . implode(',', $ids);
        if (!$this->throttle->isClaimed($claim)) {
            $this->throttle->claim($claim, self::ALERT_TTL);
            $this->events->log(
                Severity::HIGH,
                self::EVENT,
                sprintf('Checkout on cart %d matched signature %s (%s)%s', $attempt->quoteId, implode(', ', $ids), implode(', ', $types), $blocked ? ', refused' : ''),
                'quote',
                (string) $attempt->quoteId,
                ['signature_ids' => $ids, 'types' => $types, 'ip' => $attempt->ip, 'channel' => $attempt->channel, 'email_domain' => $attempt->emailDomain, 'mode' => $mode, 'blocked' => $blocked]
            );
        }

        return $blocked ? self::EVENT . ' ' . implode(',', $ids) : null;
    }

    /**
     * @return array<string, string> hmac => type
     */
    private function hmacs(Quote $quote): array
    {
        $addresses = [$quote->getBillingAddress()];
        if (!$quote->isVirtual()) {
            $addresses[] = $quote->getShippingAddress();
        }

        $hmacs = [];
        foreach ($addresses as $address) {
            if (!$address instanceof Address) {
                continue;
            }
            $data = [
                'email' => $quote->getCustomerEmail() ?: $address->getEmail(),
                'firstname' => $address->getFirstname(),
                'lastname' => $address->getLastname(),
                'street' => $address->getStreet(),
                'postcode' => $address->getPostcode(),
                'country_id' => $address->getCountryId(),
                'telephone' => $address->getTelephone(),
            ];
            foreach (SignatureValues::fromAddress($data) as $type => $canonical) {
                $hmacs[$this->values->hmac($type, $canonical)] = $type;
            }
        }
        return $hmacs;
    }
}
