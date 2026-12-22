<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Test\Unit\Service;

use Magento\Framework\App\Request\Http;
use Magento\Framework\Url;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityRatelimit\Service\RouteKey;

class RouteKeyTest extends TestCase
{
    public function testRoutedStorefrontRequestIsLowerCasedModuleControllerAction(): void
    {
        $request = $this->createMock(Http::class);
        $request->method('getModuleName')->willReturn('customer');
        $request->method('getControllerName')->willReturn('Account');
        $request->method('getActionName')->willReturn('CreatePost');

        $this->assertSame('customer/account/createpost', RouteKey::forAction($request));
    }

    public function testRewriteUsesTheTargetRouteBeforeTheNextRouterPass(): void
    {
        $request = $this->createMock(Http::class);
        $request->method('getAlias')->with(Url::REWRITE_REQUEST_PATH_ALIAS)->willReturn('women.html');
        $request->method('getPathInfo')->willReturn('/catalog/category/view/id/42/');

        $this->assertSame('catalog/category/view', RouteKey::forAction($request));
    }

    #[DataProvider('paths')]
    public function testPathKeys(string $path, string $expected): void
    {
        $this->assertSame($expected, RouteKey::forPath($path));
    }

    public static function paths(): array
    {
        return [
            'REST without store code' => ['/rest/V1/guest-carts/abc/items', 'rest/v1/guest-carts/abc/items'],
            'REST with store code' => ['/rest/default/V1/guest-carts/abc/items', 'rest/v1/guest-carts/abc/items'],
            'REST with "all"' => ['/rest/all/V1/guest-carts', 'rest/v1/guest-carts'],
            'REST store code in capitals' => ['/REST/Default/v1/Guest-Carts', 'rest/v1/guest-carts'],
            'GraphQL' => ['/graphql', 'graphql'],
            'double slashes' => ['//rest//default//V1//integration/customer/token', 'rest/v1/integration/customer/token'],
        ];
    }
}
