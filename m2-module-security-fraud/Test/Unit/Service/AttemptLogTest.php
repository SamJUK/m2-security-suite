<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Test\Unit\Service;

use Magento\Framework\Phrase;
use Magento\Payment\Gateway\Command\CommandException;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityFraud\Service\AttemptLog;

class AttemptLogTest extends TestCase
{
    public function testGatewayFailureKeepsOnlyTheClass(): void
    {
        $error = new CommandException(new Phrase('Declined for shopper@example.test'));
        $this->assertSame('CommandException', AttemptLog::describeFailure($error));
    }

    public function testNonLocalisedExceptionsKeepOnlyTheClass(): void
    {
        $this->assertSame('RuntimeException', AttemptLog::describeFailure(new \RuntimeException('SQLSTATE secret detail')));
        $this->assertSame('unknown', AttemptLog::describeFailure(null));
    }
}
