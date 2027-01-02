<?php

namespace Druidvav\AuthBundle\Entity;

use DateTime;
use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Druidvav\AuthBundle\Contract\OAuthUserInterface;

#[ORM\MappedSuperclass]
abstract class AbstractUserOAuth
{
    #[ORM\Id]
    #[ORM\Column(type: Types::INTEGER)]
    #[ORM\GeneratedValue(strategy: 'AUTO')]
    private ?int $id = null;

    #[ORM\Column(type: Types::TEXT)]
    private string $service;

    #[ORM\Column(type: Types::TEXT)]
    private string $resourceOwner;

    #[ORM\Column(type: Types::TEXT)]
    private string $externalId;

    #[ORM\Column(type: Types::TEXT)]
    private string $externalName;

    #[ORM\Column(type: Types::TEXT)]
    private ?string $externalEmail = null;

    #[ORM\Column(type: Types::JSON)]
    private array $accessToken;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private readonly DateTimeImmutable $createdTime;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $updatedTime;

    public function __construct()
    {
        $this->createdTime = new DateTimeImmutable();
        $this->updatedTime = new DateTimeImmutable();
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function setService(string $service): static
    {
        $this->service = $service;

        return $this;
    }

    public function getService(): string
    {
        return $this->service;
    }

    public function setResourceOwner(string $resourceOwner): static
    {
        $this->resourceOwner = $resourceOwner;

        return $this;
    }

    public function getResourceOwner(): string
    {
        return $this->resourceOwner;
    }

    public function setExternalId(string $externalId): static
    {
        $this->externalId = $externalId;

        return $this;
    }

    public function getExternalId(): string
    {
        return $this->externalId;
    }

    public function setExternalName(string $externalName): static
    {
        $this->externalName = $externalName;

        return $this;
    }

    public function getExternalName(): string
    {
        return $this->externalName;
    }

    public function setExternalEmail(?string $externalEmail): static
    {
        $this->externalEmail = $externalEmail;

        return $this;
    }

    public function getExternalEmail(): ?string
    {
        return $this->externalEmail;
    }

    public function setAccessToken(array $accessToken): static
    {
        $this->accessToken = $accessToken;

        return $this;
    }

    public function getAccessToken(): array
    {
        return $this->accessToken;
    }

    public function getCreatedTime(): DateTime
    {
        return DateTime::createFromImmutable($this->createdTime);
    }

    public function setUpdatedTime(DateTime $updatedTime): static
    {
        $this->updatedTime = DateTimeImmutable::createFromMutable($updatedTime);

        return $this;
    }

    public function getUpdatedTime(): DateTime
    {
        return DateTime::createFromImmutable($this->updatedTime);
    }

    abstract public function setUser(OAuthUserInterface $user): static;

    abstract public function getUser(): OAuthUserInterface;
}
