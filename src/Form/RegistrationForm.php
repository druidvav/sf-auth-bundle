<?php

namespace Druidvav\AuthBundle\Form;

use Symfony\Component\Form\AbstractType;
use Symfony\Component\Form\Extension\Core\Type\PasswordType;
use Symfony\Component\Form\Extension\Core\Type\RepeatedType;
use Symfony\Component\Form\Extension\Core\Type\SubmitType;
use Symfony\Component\Form\Extension\Core\Type\TextType;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\OptionsResolver\OptionsResolver;
use Symfony\Component\Validator\Constraints as Assert;
use Symfony\Component\Validator\Constraints\Email;

class RegistrationForm extends AbstractType
{
    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        $builder
            ->add('email', TextType::class, [
                'priority' => 50,
                'label' => 'fields.email',
                'empty_data' => '',
                'constraints' => [ new Assert\NotBlank(), new Email(mode: Email::VALIDATION_MODE_STRICT) ],
                'attr' => [ 'class' => 'form-floating mb-3', 'placeholder' => 'fields.email' ],
                'translation_domain' => 'auth',
            ])
            ->add('fullName', TextType::class, [
                'priority' => 40,
                'label' => 'fields.full_name',
                'empty_data' => '',
                'constraints' => $options['passkey_registration'] ? [new Assert\NotBlank()] : [],
                'attr' => [ 'class' => 'form-floating mb-3', 'placeholder' => 'fields.full_name' ],
                'translation_domain' => 'auth',
            ]);

        if (!$options['passkey_registration']) {
            $builder->add('newPassword', RepeatedType::class, [
                'priority' => 20,
                'type' => PasswordType::class,
                'mapped' => false,
                'invalid_message' => 'password_repeat_mismatch',
                'required' => true,
                'first_options' => [ 'label' => 'fields.password_new', 'attr' => [ 'class' => 'form-floating mb-3', 'autocomplete' => 'off', 'placeholder' => 'fields.password_new' ] ],
                'second_options' => [ 'label' => 'fields.password_repeat', 'attr' => [ 'class' => 'form-floating mb-3', 'autocomplete' => 'off', 'placeholder' => 'fields.password_repeat' ] ],
                'constraints' => [ new Assert\NotBlank(message: 'password_must_be_filled'), new Assert\Length(min: 8, max: 4096) ],
                'translation_domain' => 'auth',
            ]);
        }

        $builder->add('submit', SubmitType::class, [
            'priority' => 0,
            'label' => $options['passkey_registration'] ? 'passkey.register' : 'action.register',
            'translation_domain' => 'auth',
        ]);
    }

    public function configureOptions(OptionsResolver $resolver): void
    {
        $resolver->setDefaults(['passkey_registration' => false]);
        $resolver->setAllowedTypes('passkey_registration', 'bool');
    }
}
