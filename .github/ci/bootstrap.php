<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

use Magento\Framework\Code\Generator\Io;
use Magento\Framework\Filesystem\Driver\File;
use Magento\Framework\Phrase;
use Magento\Framework\Phrase\Renderer\Placeholder;
use Magento\Framework\TestFramework\Unit\Autoloader\ExtensionAttributesGenerator;
use Magento\Framework\TestFramework\Unit\Autoloader\ExtensionAttributesInterfaceGenerator;
use Magento\Framework\TestFramework\Unit\Autoloader\FactoryGenerator;
use Magento\Framework\TestFramework\Unit\Autoloader\GeneratedClassesAutoloader;
use Magento\Framework\TestFramework\Unit\Autoloader\ProxyGenerator;

// The parts of Magento's dev/tests/unit bootstrap the suite's tests need: Composer autoload,
// on-the-fly factories and proxies, __() rendering and a BP to stand in for the Magento root.
require __DIR__ . '/vendor/autoload.php';

if (!defined('BP')) {
    define('BP', sys_get_temp_dir() . '/m2-suite-security-root');
}
require_once __DIR__ . '/vendor/magento/framework/Phrase/__.php';

$generated = new GeneratedClassesAutoloader(
    [
        new ExtensionAttributesGenerator(),
        new ExtensionAttributesInterfaceGenerator(),
        new FactoryGenerator(),
        new ProxyGenerator(),
    ],
    new Io(new File(), sys_get_temp_dir() . '/m2-suite-security-generated')
);
spl_autoload_register([$generated, 'load']);

Phrase::setRenderer(new Placeholder());
