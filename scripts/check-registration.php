<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

use Magento\Framework\Component\ComponentRegistrar;

$loader = require getcwd() . '/vendor/autoload.php';
$registrar = new ComponentRegistrar();
$root = getcwd() . '/vendor/samjuk/m2-security-suite';
foreach (array_slice($argv, 1) as $name) {
    $id = 'SamJUK_Security' . $name;
    $path = $root . '/m2-module-security-' . strtolower($name);
    if ($registrar->getPath(ComponentRegistrar::MODULE, $id) !== $path
        || (string) simplexml_load_file($path . '/etc/module.xml')->module['name'] !== $id
    ) {
        throw new RuntimeException("Wrong module registration for $id");
    }
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($path)) as $file) {
        if ($file->getExtension() !== 'php' || $file->getFilename() === 'registration.php') {
            continue;
        }
        $relative = substr($file->getPathname(), strlen($path) + 1, -4);
        $class = 'SamJUK\\Security' . $name . '\\' . str_replace('/', '\\', $relative);
        if (realpath((string) $loader->findFile($class)) !== $file->getPathname()) {
            throw new RuntimeException("Cannot autoload $class");
        }
    }
}
