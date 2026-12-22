<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service\SelfWatch;

use Magento\Framework\App\DeploymentConfig\Reader;
use Magento\Framework\FlagManager;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityBase\Service\SelfWatch\ModuleStateWatch;

class ModuleStateWatchTest extends TestCase
{
    private array $flag = [];

    public function testFirstRunOnlySnapshots(): void
    {
        $events = $this->createMock(SecurityEventService::class);
        $events->expects($this->never())->method('critical');

        $changes = $this->watch(['SamJUK_SecurityBase' => 1, 'Magento_Csp' => 1], $events)->check();

        $this->assertSame(['disabled' => [], 'enabled' => []], $changes);
        $this->assertSame(['Magento_Csp' => 1, 'SamJUK_SecurityBase' => 1], $this->flag[ModuleStateWatch::FLAG]);
    }

    public function testDisablingOrRemovingAWatchedModuleIsCritical(): void
    {
        $this->flag[ModuleStateWatch::FLAG] = [
            'Magento_TwoFactorAuth' => 1,
            'Magento_ReCaptchaAdminUi' => 1,
            'SamJUK_SecurityWebapi' => 1,
            'SamJUK_SecurityBase' => 1,
        ];
        $events = $this->createMock(SecurityEventService::class);
        $events->expects($this->once())->method('critical')->with(
            'suite.module.disabled',
            'base',
            $this->stringContains('Magento_TwoFactorAuth, SamJUK_SecurityWebapi')
        );

        $changes = $this->watch([
            'Magento_TwoFactorAuth' => 0,
            'Magento_ReCaptchaAdminUi' => 1,
            'SamJUK_SecurityBase' => 1,
            'SamJUK_Video' => 0,
            'Magento_Catalog' => 0,
        ], $events)->check();

        $this->assertSame(['Magento_TwoFactorAuth', 'SamJUK_SecurityWebapi'], $changes['disabled']);
    }

    private function watch(array $modules, SecurityEventService $events): ModuleStateWatch
    {
        $reader = $this->createMock(Reader::class);
        $reader->method('load')->willReturn(['modules' => $modules]);
        $flags = $this->createMock(FlagManager::class);
        $flags->method('getFlagData')->willReturnCallback(fn ($code) => $this->flag[$code] ?? null);
        $flags->method('saveFlag')->willReturnCallback(function ($code, $value) {
            $this->flag[$code] = $value;
            return true;
        });
        return new ModuleStateWatch($reader, $flags, $events);
    }
}
