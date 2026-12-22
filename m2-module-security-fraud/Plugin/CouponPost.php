<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Plugin;

use Magento\Checkout\Controller\Cart\CouponPost as Subject;
use Magento\Checkout\Model\Session as CheckoutSession;
use Magento\Framework\Controller\Result\RedirectFactory;
use Magento\Framework\Escaper;
use Magento\Framework\Message\ManagerInterface;
use SamJUK\SecurityFraud\Service\CouponGuard;
use SamJUK\SecurityFraud\Service\Guard;

/**
 * The Luma cart page applies coupons straight on the quote, never through
 * CouponManagementInterface. A code is invalid when core did not keep it on the quote.
 */
class CouponPost
{
    public function __construct(
        private readonly CouponGuard $coupons,
        private readonly CheckoutSession $checkoutSession,
        private readonly ManagerInterface $messages,
        private readonly RedirectFactory $redirects,
        private readonly Escaper $escaper,
        private readonly Guard $guard
    ) {
    }

    public function aroundExecute(Subject $subject, callable $proceed)
    {
        $request = $subject->getRequest();
        $code = $request->getParam('remove') == 1 ? '' : trim((string) $request->getParam('coupon_code', ''));
        if ($code === '') {
            return $proceed();
        }
        if ($this->coupons->isBlocked()) {
            $this->messages->addErrorMessage(__('The coupon code "%1" is not valid.', $this->escaper->escapeHtml($code)));
            return $this->redirects->create()->setPath('checkout/cart');
        }

        $result = $proceed();
        $this->guard->run(function () use ($code): void {
            if (!CouponGuard::codeMatches($code, $this->checkoutSession->getQuote()->getCouponCode())) {
                $this->coupons->recordInvalid($code);
            }
        }, 'checking a cart page coupon');
        return $result;
    }
}
