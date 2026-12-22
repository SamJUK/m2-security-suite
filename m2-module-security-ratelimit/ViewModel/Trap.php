<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\ViewModel;

use Magento\Framework\UrlInterface;
use Magento\Framework\View\Element\Block\ArgumentInterface;
use SamJUK\SecurityRatelimit\Model\Config;
use SamJUK\SecurityRatelimit\Service\TokenSigner;

class Trap implements ArgumentInterface
{
    public function __construct(
        private readonly Config $config,
        private readonly UrlInterface $url,
        private readonly TokenSigner $tokenSigner
    ) {
    }

    public function getHoneypotUrl(): ?string
    {
        $slug = $this->config->isHoneypotEnabled() ? $this->config->getHoneypotSlug() : '';
        return $slug === '' ? null : $this->url->getDirectUrl($slug);
    }

    public function getTokenUrl(): string
    {
        return $this->url->getUrl('srl/token');
    }

    public function getCookieName(): string
    {
        return $this->tokenSigner->cookieName();
    }
}
