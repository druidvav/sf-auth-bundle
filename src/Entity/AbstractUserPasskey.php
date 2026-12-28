<?php

namespace Druidvav\AuthBundle\Entity;

use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Druidvav\AuthBundle\Contract\AuthUserInterface;

#[ORM\MappedSuperclass]
abstract class AbstractUserPasskey
{
    #[ORM\Id]
    #[ORM\Column(type: Types::INTEGER)]
    #[ORM\GeneratedValue(strategy: 'IDENTITY')]
    private ?int $id = null;

    #[ORM\Column(name: 'credential_id', type: Types::TEXT, unique: true)]
    private readonly string $credentialId;

    #[ORM\Column(name: 'user_handle', type: Types::TEXT)]
    private readonly string $userHandle;

    #[ORM\Column(name: 'credential_source', type: Types::JSON)]
    private array $credentialSource;

    #[ORM\Column(type: Types::TEXT)]
    private string $name;

    #[ORM\Column(name: 'created_time', type: Types::DATETIME_IMMUTABLE)]
    private readonly DateTimeImmutable $createdTime;

    #[ORM\Column(name: 'last_used_time', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $lastUsedTime = null;

    public function __construct(string $credentialId, string $userHandle, array $credentialSource, string $name)
    {
        $this->credentialId = $credentialId;
        $this->userHandle = $userHandle;
        $this->credentialSource = $credentialSource;
        $this->name = $name;
        $this->createdTime = new DateTimeImmutable();
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getCredentialId(): string
    {
        return $this->credentialId;
    }

    public function getUserHandle(): string
    {
        return $this->userHandle;
    }

    public function getName(): string
    {
        return $this->name;
    }

    public function setName(string $name): void
    {
        $this->name = $name;
    }

    public function getCreatedTime(): DateTimeImmutable
    {
        return $this->createdTime;
    }

    public function getLastUsedTime(): ?DateTimeImmutable
    {
        return $this->lastUsedTime;
    }

    abstract public function setUser(AuthUserInterface $user): static;

    abstract public function getUser(): AuthUserInterface;
}
