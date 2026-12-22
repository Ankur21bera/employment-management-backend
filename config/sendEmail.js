import nodemailer from 'nodemailer';

const transporter = nodemailer.createTransport({
    host:"smtp.gmail.com",
    port:587,
    secure:false,

    auth:{
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS,
    },
    tls:{
        rejectUnauthorized:false
    }
})

export const sendOtpEmail = async (email,otp) => {
    await transporter.sendMail({from:process.env.EMAIL_USER,to:email,subject:"Password Reset Otp",
         html: `
      <div style="font-family: Arial, sans-serif;">
        <h2>Password Reset</h2>
        <p>Your password reset OTP is:</p>
        <h1>${otp}</h1>
        <p>This OTP will expire in <b>1 minute</b>.</p>
        <p>If you did not request a password reset, please ignore this email.</p>
      </div>
    `,
    })
}

