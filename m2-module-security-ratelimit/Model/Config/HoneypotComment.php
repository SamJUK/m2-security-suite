<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Model\Config;

use Magento\Config\Model\Config\CommentInterface;
use Magento\Framework\Escaper;
use SamJUK\SecurityRatelimit\Model\Config;

class HoneypotComment implements CommentInterface
{
    public function __construct(
        private readonly Config $config,
        private readonly Escaper $escaper
    ) {
    }

    public function getCommentText($elementValue)
    {
        $slug = $this->config->getHoneypotSlug();
        if ($slug === '') {
            return (string) __('No valid slug: 8 to 64 lower-case letters, digits or hyphens. The honeypot is inactive until one is set.');
        }
        return (string) __(
            'Derived from the install secret unless you set one here. Add this line to robots.txt (Content &gt; Design &gt; Configuration &gt; Search Engine Robots) so well-behaved crawlers never follow the hidden link: %1. A daily check raises a LOW event while it is missing.',
            '<code>Disallow: /' . $this->escaper->escapeHtml($slug) . '</code>'
        );
    }
}
