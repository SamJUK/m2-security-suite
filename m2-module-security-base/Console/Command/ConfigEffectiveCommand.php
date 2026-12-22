<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Console\Command;

use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Console\Cli;
use SamJUK\SecurityBase\Api\JitteredConfigInterface;
use SamJUK\SecurityBase\Service\InstallJitter;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

class ConfigEffectiveCommand extends Command
{
    /**
     * @param JitteredConfigInterface[] $sources
     */
    public function __construct(
        private readonly InstallJitter $jitter,
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly array $sources = [],
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:config:effective')
            ->setDescription('List every per-install randomised threshold with its default, factor and effective value');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $output->writeln(sprintf('Jitter seed: %s (%s)', $this->jitter->getSeed(), InstallJitter::XML_PATH_SEED));

        $table = new Table($output);
        $table->setHeaders(['Path', 'Default', 'Factor', 'Effective', 'Source']);
        foreach ($this->sources as $source) {
            if (!$source instanceof JitteredConfigInterface) {
                continue;
            }
            foreach ($source->getJitteredDefaults() as $path => $default) {
                $stored = $this->scopeConfig->getValue($path);
                $overridden = is_numeric($stored);
                $table->addRow([
                    $path,
                    $default,
                    sprintf('%.3f', $this->jitter->factor($path)),
                    $overridden ? $stored : $this->jitter->jitter($path, $default),
                    $overridden ? 'admin' : 'randomised',
                ]);
            }
        }
        $table->render();
        return Cli::RETURN_SUCCESS;
    }
}
