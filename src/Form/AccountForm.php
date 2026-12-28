<?php

namespace Druidvav\AuthBundle\Form;

use Symfony\Component\Form\AbstractType;
use Symfony\Component\Form\Extension\Core\Type\EmailType;
use Symfony\Component\Form\Extension\Core\Type\PasswordType;
use Symfony\Component\Form\Extension\Core\Type\SubmitType;
use Symfony\Component\Form\Extension\Core\Type\TextType;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\OptionsResolver\OptionsResolver;
use Symfony\Component\Validator\Constraints as Assert;
use Symfony\Component\Validator\Constraints\Email;

class AccountForm extends AbstractType
{
    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        if ($options['email_enabled']) {
            $builder->add('email', EmailType::class, [
                'priority' => 40,
                'mapped' => false,
                'label' => 'fields.email',
                'empty_data' => '',
                'constraints' => [new Assert\NotBlank(), new Email(mode: Email::VALIDATION_MODE_STRICT)],
                'attr' => ['class' => 'form-floating mb-3', 'placeholder' => 'fields.email'],
            ]);
        }

        $builder->add('fullName', TextType::class, [
            'priority' => 30,
            'label' => 'fields.full_name',
            'empty_data' => '',
            'attr' => ['class' => 'form-floating mb-3', 'placeholder' => 'fields.full_name'],
        ]);

        if ($options['email_enabled'] && $options['has_password']) {
            $builder->add('checkPassword', PasswordType::class, [
                'priority' => 10,
                'mapped' => false,
                'required' => false,
                'label' => 'fields.password_current',
                'help' => 'page_account.password_required_for_email',
                'attr' => [
                    'class' => 'form-floating mb-3',
                    'placeholder' => 'fields.password_current',
                    'autocomplete' => 'current-password',
                ],
            ]);
        }

        $builder->add('save', SubmitType::class, ['label' => 'action.save']);
    }

    public function configureOptions(OptionsResolver $resolver): void
    {
        $resolver->setDefaults(['has_password' => true, 'email_enabled' => true, 'translation_domain' => 'auth']);
        $resolver->setAllowedTypes('has_password', 'bool');
        $resolver->setAllowedTypes('email_enabled', 'bool');
    }
}
