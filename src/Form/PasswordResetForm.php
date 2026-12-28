<?php
namespace Druidvav\AuthBundle\Form;

use Symfony\Component\Form\AbstractType;
use Symfony\Component\Form\Extension\Core\Type\PasswordType;
use Symfony\Component\Form\Extension\Core\Type\RepeatedType;
use Symfony\Component\Form\Extension\Core\Type\SubmitType;
use Symfony\Component\Form\Extension\Core\Type\TextType;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\Validator\Constraints as Assert;
use Symfony\Component\Validator\Constraints\Email;

class PasswordResetForm extends AbstractType
{
    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        $builder
            ->add('email', TextType::class, [
                'label' => 'fields.email',
                'attr' => [ 'class' => 'form-floating mb-3' ],
                'constraints' => [ new Assert\NotBlank(), new Email() ],
                'translation_domain' => 'auth',
                'disabled' => true,
            ])
            ->add('newPassword', RepeatedType::class, [
                'type' => PasswordType::class,
                'mapped' => false,
                'invalid_message' => 'password_repeat_mismatch',
                'required' => false,
                'first_options'  => [ 'label' => 'fields.password_new', 'attr' => [ 'class' => 'form-floating mb-3', 'autocomplete' => 'off', 'placeholder' => 'fields.password_new' ] ],
                'second_options' => [ 'label' => 'fields.password_repeat', 'attr' => [ 'class' => 'form-floating mb-3', 'autocomplete' => 'off', 'placeholder' => 'fields.password_repeat' ] ],
                'constraints' => [ new Assert\NotBlank(message: 'password_must_be_filled'), new Assert\Length(min: 8, max: 4096) ],
                'translation_domain' => 'auth',
            ])
            ->add('submit', SubmitType::class, [
                'label' => 'page_password_set.submit',
                'translation_domain' => 'auth',
            ]);
    }
}
