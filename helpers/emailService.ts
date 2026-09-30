import * as nodemailer from "nodemailer";
const serverUrl = process.env.FRONTEND_URL || `http://localhost:${process.env.PORT || 3000}`;
export class EmailService {
  private transporter;

  constructor() {
    // Configurá tus variables de entorno (.env) para SMTP (ej: Mailtrap, Sendgrid, etc.)
    this.transporter = nodemailer.createTransport({
      host: process.env.SMTP_HOST || "sandbox.smtp.mailtrap.io",
      port: parseInt(process.env.SMTP_PORT || "2525"),
      auth: {
        user: process.env.SMTP_USER || "2000fdc6619483",
        pass: process.env.SMTP_PASS || "586349f2bdfae4",
      },
    });
  }

  async sendVerificationEmail(email: string, token: string): Promise<void> {

    const verificationUrl = `${serverUrl}/validation?token=${token}`;

    const mailOptions = {
    from: `"Radar Security" <${process.env.SMTP_FROM}>`,
    to: email,
      subject: "Verifica tu cuenta de Radar",
      html: `
        <div style="font-family: sans-serif; max-width: 600px; margin: auto; padding: 20px; border: 1px solid #eee;">
          <h2 style="color: #333;">Bienvenido al Radar</h2>
          <p>Para activar tu cuenta y poder utilizar la suite de reconocimiento, confirma tu dirección de correo electrónico haciendo clic en el siguiente botón:</p>
          <div style="margin: 30px 0; text-align: center;">
            <a href="${verificationUrl}" style="background-color: #000; color: #fff; padding: 12px 24px; text-decoration: none; border-radius: 4px; font-weight: bold;">
              Confirmar Cuenta
            </a>
          </div>
          <p style="font-size: 12px; color: #666;">Si no creaste esta cuenta, puedes ignorar este correo.</p>
        </div>
      `,
    };

    try {
  const  info=    await this.transporter.sendMail(mailOptions);
  console.log("[SMTP SUCCESS] MessageID:", info.messageId, "Response:", info.response);
    } catch (error) {
      console.error("[EMAIL ERROR] Error al enviar correo de verificación:", error);
      throw new Error("Failed to send verification email");
    }
  }

  async sendInvitationEmail(email: string, token: string, acceptUrl?: string): Promise<void> {
    const url = acceptUrl || `${serverUrl}/dashboard/organization/accept?token=${token}`;
    const mailOptions = {
    from: `"Radar Security" <${process.env.SMTP_FROM}>` , 
    to: email,
      subject: "Has sido invitado a una organización en Radar",
      html: `
        <div style="font-family: sans-serif; max-width: 600px; margin: auto; padding: 20px; border: 1px solid #eee;">
          <h2 style="color: #333;">Has sido invitado a Radar</h2>
          <p>Te han invitado a formar parte de una organización. Para aceptar, haz clic en el siguiente botón:</p>
          <div style="margin: 30px 0; text-align: center;">
            <a href="${url}" style="background-color: #000; color: #fff; padding: 12px 24px; text-decoration: none; border-radius: 4px; font-weight: bold;">Aceptar Invitación</a>
          </div>
          <p style="font-size: 12px; color: #666;">Si no esperabas esta invitación, ignora este correo.</p>
        </div>
      `,
    };

    try {
  const info=    await this.transporter.sendMail(mailOptions);
  console.log(info)
    } catch (error) {
      console.error("[EMAIL ERROR] Error al enviar correo de invitación:", error);
      throw new Error("Failed to send invitation email");
    }
  }
}

export const emailService = new EmailService();


