<?php
namespace Druidvav\AuthBundle\Form;

use Symfony\Component\Form\AbstractType;
use Symfony\Component\Form\Extension\Core\Type\SubmitType;
use Symfony\Component\Form\Extension\Core\Type\TextType;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\Validator\Constraints as Assert;
use Symfony\Component\Validator\Constraints\Email;

class PasswordResetRequestForm extends AbstractType
{
    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        $builder
            ->add('email', TextType::class, [
                'label' => 'fields.email',
                'constraints' => [ new Assert\NotBlank(), new Email() ],
                'attr' => [ 'class' => 'form-floating mb-3', 'placeholder' => 'fields.email' ],
                'translation_domain' => 'auth',
            ])
            ->add('submit', SubmitType::class, [
                'label' => 'page_password_reset.submit',
                'translation_domain' => 'auth',
            ]);
    }
}
