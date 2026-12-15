import { Request, Response, NextFunction } from "express";
import jwt, { JwtPayload } from "jsonwebtoken";
import dotenv from "dotenv";

dotenv.config();

/* =====================================================
   JWT SECRET
===================================================== */

function getJwtSecret(): string {

    const secret = process.env.JWT_SECRET;

    if (!secret) {
        throw new Error(
            "ไม่พบ JWT_SECRET ในไฟล์ .env"
        );
    }

    return secret;
}

const JWT_SECRET: string = getJwtSecret();


/* =====================================================
   AUTH REQUEST
===================================================== */

export interface AuthRequest extends Request {

    admin?: {
        id: string;
        username: string;
    };

}


/* =====================================================
   JWT PAYLOAD
===================================================== */

interface AdminTokenPayload extends JwtPayload {

    id: string;
    username: string;

}


/* =====================================================
   AUTH MIDDLEWARE
===================================================== */

export function authMiddleware(
    req: AuthRequest,
    res: Response,
    next: NextFunction
) {

    try {

        /* ---------------------------------------------
           อ่าน Authorization Header
        --------------------------------------------- */

        const authHeader =
            req.headers.authorization;


        /* ---------------------------------------------
           ไม่มี Header
        --------------------------------------------- */

        if (!authHeader) {

            return res.status(401).json({

                success: false,

                message:
                    "กรุณาเข้าสู่ระบบ"

            });

        }


        /* ---------------------------------------------
           ตรวจสอบ Bearer
        --------------------------------------------- */

        if (
            !authHeader.startsWith("Bearer ")
        ) {

            return res.status(401).json({

                success: false,

                message:
                    "รูปแบบ Authorization ไม่ถูกต้อง"

            });

        }


        /* ---------------------------------------------
           ดึง Token
        --------------------------------------------- */

        const token =
            authHeader
                .substring(7)
                .trim();


        if (!token) {

            return res.status(401).json({

                success: false,

                message:
                    "ไม่พบ Token"

            });

        }


        /* ---------------------------------------------
           ตรวจสอบ JWT
        --------------------------------------------- */

        const decoded =
            jwt.verify(
                token,
                JWT_SECRET
            );


        /* ---------------------------------------------
           JWT อาจเป็น string
        --------------------------------------------- */

        if (
            typeof decoded !== "object" ||
            decoded === null
        ) {

            return res.status(401).json({

                success: false,

                message:
                    "Token ไม่ถูกต้อง"

            });

        }


        /* ---------------------------------------------
           ตรวจสอบข้อมูล Admin
        --------------------------------------------- */

        if (
            typeof decoded.id !== "string" ||
            typeof decoded.username !== "string"
        ) {

            return res.status(401).json({

                success: false,

                message:
                    "ข้อมูลใน Token ไม่ถูกต้อง"

            });

        }


        /* ---------------------------------------------
           แปลงเป็น Admin Token
        --------------------------------------------- */

        const adminToken =
            decoded as AdminTokenPayload;


        /* ---------------------------------------------
           เก็บข้อมูล Admin
           ไว้ใน Request
        --------------------------------------------- */

        req.admin = {

            id:
                adminToken.id,

            username:
                adminToken.username

        };


        /* ---------------------------------------------
           ไปยัง API ถัดไป
        --------------------------------------------- */

        next();

    }

    catch (error) {

        console.error(
            "JWT Error:",
            error
        );

        return res.status(401).json({

            success: false,

            message:
                "Token หมดอายุหรือไม่ถูกต้อง"

        });

    }

}