<?php

namespace Druidvav\AuthBundle\Contract;

use Symfony\Component\HttpFoundation\Request;

interface OAuthContinuationInterface
{
    public function getRequestToken(string $targetPath): ?string;

    public function isPendingRequest(string $requestToken): bool;

    public function getTargetPath(Request $request, ?string $targetPath, ?string $requestToken): ?string;
}
