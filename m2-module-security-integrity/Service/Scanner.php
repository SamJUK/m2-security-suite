<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

class Scanner
{
    public function __construct(
        private readonly Manifest $manifest,
        private readonly PackageScan $packages
    ) {
    }

    /**
     * @return array{manifest: array, packages: array[], packages_recorded: int, packages_complete: bool}
     */
    public function scan(): array
    {
        $manifest = $this->manifest->scan();
        $packages = $this->packages->run();
        return [
            'manifest' => $manifest,
            'packages' => $packages['findings'],
            'packages_recorded' => $packages['recorded'],
            'packages_complete' => $packages['complete'],
        ];
    }
}
