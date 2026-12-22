<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Block;

use Magento\Framework\Escaper;
use Magento\Framework\View\Helper\SecureHtmlRenderer;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Block\Adminhtml\Dashboard;

class DashboardTest extends TestCase
{
    public function testEachChartHasOneCanvasAndAnAccessibleTable(): void
    {
        $html = $this->renderDashboard(2);
        self::assertSame(2, substr_count($html, '<canvas '));
        self::assertSame(1, substr_count($html, 'data-chart="trend"'));
        self::assertSame(1, substr_count($html, 'data-chart="hourly"'));
        self::assertSame(2, substr_count($html, '<details>'));
        self::assertStringContainsString('2026-01-01', $html);
        self::assertStringContainsString('15:00', $html);
    }

    public function testEmptyDashboardHasNoBlankCharts(): void
    {
        $html = $this->renderDashboard(0);
        self::assertStringContainsString('No events in the last 14 days.', $html);
        self::assertStringContainsString('No events in the last 24 hours.', $html);
        self::assertStringNotContainsString('<canvas', $html);
    }

    private function renderDashboard(int $count): string
    {
        $block = $this->createMock(Dashboard::class);
        $block->method('getRecentEventsBySeverity')->willReturn(['INFO' => $count]);
        $block->method('getEventsTrend')->willReturn(['2026-01-01' => ['INFO' => $count]]);
        $block->method('getHourlyDistribution')->willReturn([15 => $count]);
        $escaper = $this->createStub(Escaper::class);
        $escaper->method('escapeHtml')->willReturnCallback(static fn ($s) => (string) $s);
        $secureRenderer = $this->createStub(SecureHtmlRenderer::class);
        ob_start();
        try {
            require dirname(__DIR__, 3) . '/view/adminhtml/templates/dashboard.phtml';
            return (string) ob_get_contents();
        } finally {
            ob_end_clean();
        }
    }
}
