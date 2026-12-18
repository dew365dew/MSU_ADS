import express, {
    Request,
    Response
} from "express";

import cors from "cors";
import dotenv from "dotenv";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import multer from "multer";
import crypto from "crypto";

import {
    supabase,
    STORAGE_BUCKET
} from "./supabase.js";

import {
    authMiddleware,
    AuthRequest
} from "./auth.js";


dotenv.config();


const app = express();

const PORT =
    Number(process.env.PORT) || 5000;

const JWT_SECRET =
    process.env.JWT_SECRET;


if (!JWT_SECRET) {

    throw new Error(
        "ไม่พบ JWT_SECRET ใน .env"
    );

}


/* =====================================================
   MIDDLEWARE
===================================================== */

app.use(
    cors({
        origin: true,
        credentials: true
    })
);

app.use(
    express.json()
);

app.use(
    express.urlencoded({
        extended: true
    })
);


/* =====================================================
   MULTER
===================================================== */

const upload = multer({

    storage:
        multer.memoryStorage(),

    limits: {

        fileSize:
            10 * 1024 * 1024

    }

});


/* =====================================================
   HELPER
===================================================== */

function makeSlug(
    text: string
) {

    return text
        .trim()
        .toLowerCase()
        .replace(/\s+/g, "-")
        .replace(
            /[^\u0E00-\u0E7Fa-zA-Z0-9-]/g,
            ""
        )
        .replace(
            /-+/g,
            "-"
        );

}


function getExtension(
    filename: string
) {

    const parts =
        filename.split(".");

    if (
        parts.length < 2
    ) {

        return "jpg";

    }

    return (
        parts.pop()?.toLowerCase()
        || "jpg"
    );

}


function getPublicUrl(
    path: string | null
) {

    if (!path) {

        return null;

    }

    const {
        data
    } =
        supabase.storage
            .from(
                STORAGE_BUCKET
            )
            .getPublicUrl(
                path
            );

    return data.publicUrl;

}


/* =====================================================
   UPLOAD IMAGE
===================================================== */

async function uploadImage(
    file: Express.Multer.File,
    folder: string
) {

    const extension =
        getExtension(
            file.originalname
        );

    const filename =
        `${crypto.randomUUID()}.${extension}`;

    const filePath =
        `${folder}/${filename}`;

    const {
        error
    } =
        await supabase.storage
            .from(
                STORAGE_BUCKET
            )
            .upload(
                filePath,
                file.buffer,
                {
                    contentType:
                        file.mimetype,

                    upsert:
                        false
                }
            );

    if (error) {

        throw error;

    }

    return {

        path:
            filePath,

        url:
            getPublicUrl(
                filePath
            )

    };

}


/* =====================================================
   DELETE STORAGE IMAGE
===================================================== */

async function deleteStorageFile(
    path: string | null
) {

    if (!path) {

        return;

    }

    const {
        error
    } =
        await supabase.storage
            .from(
                STORAGE_BUCKET
            )
            .remove([
                path
            ]);

    if (error) {

        console.error(
            "ลบไฟล์ Storage ไม่สำเร็จ:",
            error.message
        );

    }

}


/* =====================================================
   HOME
===================================================== */

app.get(
    "/",

    (
        req: Request,
        res: Response
    ) => {

        return res.json({

            success:
                true,

            message:
                "ADS API is running",

            version:
                "1.0.0"

        });

    }
);


/* =====================================================
   AUTH
===================================================== */


/*
POST /api/auth/login
*/

app.post(
    "/api/auth/login",

    async (
        req: Request,
        res: Response
    ) => {

        try {

            const {
                username,
                password
            } = req.body;


            if (
                !username ||
                !password
            ) {

                return res.status(
                    400
                ).json({

                    success:
                        false,

                    message:
                        "กรุณากรอก username และ password"

                });

            }


            const {
                data: admin,
                error
            } =
                await supabase
                    .from("admins")
                    .select("*")
                    .eq(
                        "username",
                        username
                    )
                    .maybeSingle();


            if (error) {

                throw error;

            }


            if (!admin) {

                return res.status(
                    401
                ).json({

                    success:
                        false,

                    message:
                        "Username หรือ Password ไม่ถูกต้อง"

                });

            }


            if (!admin.is_active) {

                return res.status(
                    403
                ).json({

                    success:
                        false,

                    message:
                        "บัญชีนี้ถูกปิดใช้งาน"

                });

            }


            const passwordCorrect =
                await bcrypt.compare(
                    password,
                    admin.password_hash
                );


            if (!passwordCorrect) {

                return res.status(
                    401
                ).json({

                    success:
                        false,

                    message:
                        "Username หรือ Password ไม่ถูกต้อง"

                });

            }


            const token =
                jwt.sign(

                    {
                        id:
                            admin.id,

                        username:
                            admin.username
                    },

                    JWT_SECRET,

                    {
                        expiresIn:
                            "8h"
                    }

                );


            await supabase
                .from("admins")
                .update({

                    last_login_at:
                        new Date()
                            .toISOString()

                })
                .eq(
                    "id",
                    admin.id
                );


            return res.json({

                success:
                    true,

                message:
                    "เข้าสู่ระบบสำเร็จ",

                token,

                admin: {

                    id:
                        admin.id,

                    username:
                        admin.username,

                    full_name:
                        admin.full_name,

                    email:
                        admin.email

                }

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "เกิดข้อผิดพลาดในการเข้าสู่ระบบ"

            });

        }

    }
);


/* =====================================================
   CHECK LOGIN
===================================================== */

app.get(
    "/api/auth/me",

    authMiddleware,

    async (
        req: AuthRequest,
        res: Response
    ) => {

        return res.json({

            success:
                true,

            admin:
                req.admin

        });

    }
);


/* =====================================================
   PERSONNEL
===================================================== */


/*
GET ALL PERSONNEL

GET /api/personnel
*/

app.get(
    "/api/personnel",

    async (
        req: Request,
        res: Response
    ) => {

        try {

            const {
                data,
                error
            } =
                await supabase
                    .from("personnel")
                    .select("*")
                    .eq(
                        "is_active",
                        true
                    )
                    .order(
                        "sort_order",
                        {
                            ascending:
                                true
                        }
                    )
                    .order(
                        "created_at",
                        {
                            ascending:
                                false
                        }
                    );


            if (error) {

                throw error;

            }


            return res.json({

                success:
                    true,

                data

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "ไม่สามารถดึงข้อมูลบุคลากรได้"

            });

        }

    }
);


/* =====================================================
   GET PERSONNEL BY SLUG
===================================================== */

/*
ตัวอย่าง:

GET /api/personnel/slug/ทดสอบ-ทดสอบ-1797326972178

สำคัญ:
Route นี้ต้องอยู่ก่อน

GET /api/personnel/:id

เพราะไม่อย่างนั้น Express อาจมองคำว่า "slug"
เป็นค่า id
*/

app.get(
    "/api/personnel/slug/:slug",

    async (
        req: Request,
        res: Response
    ) => {

        try {

            const rawSlug =
                req.params.slug;


            const slug =
                decodeURIComponent(

                    Array.isArray(
                        rawSlug
                    )
                        ? rawSlug[0]
                        : rawSlug

                ).trim();


            console.log(
                "================================"
            );

            console.log(
                "GET PERSONNEL BY SLUG"
            );

            console.log(
                "Slug:",
                slug
            );

            console.log(
                "================================"
            );


            const {
                data,
                error
            } =
                await supabase
                    .from("personnel")
                    .select("*")
                    .eq(
                        "slug",
                        slug
                    )
                    .eq(
                        "is_active",
                        true
                    )
                    .maybeSingle();


            if (error) {

                console.error(
                    "Get personnel by slug error:",
                    error
                );


                return res.status(
                    500
                ).json({

                    success:
                        false,

                    message:
                        "ไม่สามารถโหลดข้อมูลบุคลากรได้",

                    error:
                        error.message

                });

            }


            if (!data) {

                console.log(
                    "ไม่พบ personnel slug:",
                    slug
                );


                return res.status(
                    404
                ).json({

                    success:
                        false,

                    message:
                        "ไม่พบบุคลากร"

                });

            }


            console.log(
                "พบ personnel:",
                data.id
            );


            return res.json({

                success:
                    true,

                data

            });


        } catch (error) {

            console.error(
                "Get personnel by slug error:",
                error
            );


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "เกิดข้อผิดพลาดในการโหลดข้อมูล"

            });

        }

    }
);


/*
GET PERSONNEL BY ID

ต้องอยู่หลัง /slug/:slug
*/

app.get(
    "/api/personnel/:id",

    async (
        req: Request,
        res: Response
    ) => {

        try {

            const id =
                String(
                    req.params.id
                );


            const {
                data,
                error
            } =
                await supabase
                    .from("personnel")
                    .select("*")
                    .eq(
                        "id",
                        id
                    )
                    .maybeSingle();


            if (error) {

                throw error;

            }


            if (!data) {

                return res.status(
                    404
                ).json({

                    success:
                        false,

                    message:
                        "ไม่พบบุคลากร"

                });

            }


            return res.json({

                success:
                    true,

                data

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "ไม่สามารถดึงข้อมูลบุคลากรได้"

            });

        }

    }
);


/* =====================================================
   CREATE PERSONNEL
===================================================== */

app.post(
    "/api/personnel",

    authMiddleware,

    upload.single("image"),

    async (
        req: AuthRequest,
        res: Response
    ) => {

        try {

            const body =
                req.body;


            const fullName =
                `${body.first_name || ""} ${body.last_name || ""}`
                    .trim();


            const slug =
                makeSlug(
                    fullName ||
                    body.email ||
                    crypto.randomUUID()
                )
                +
                "-"
                +
                Date.now();


            let imagePath:
                string | null =
                null;


            let imageUrl:
                string | null =
                null;


            if (req.file) {

                const uploaded =
                    await uploadImage(
                        req.file,
                        "personnel"
                    );


                imagePath =
                    uploaded.path;


                imageUrl =
                    uploaded.url;

            }


            const {
                data,
                error
            } =
                await supabase
                    .from("personnel")
                    .insert({

                        slug,

                        prefix:
                            body.prefix ||
                            null,

                        first_name:
                            body.first_name ||
                            null,

                        last_name:
                            body.last_name ||
                            null,

                        position:
                            body.position ||
                            "อาจารย์",

                        department:
                            body.department ||
                            null,

                        phone:
                            body.phone ||
                            null,

                        email:
                            body.email ||
                            null,

                        appointment_enabled:
                            body.appointment_enabled ===
                                "true" ||
                            body.appointment_enabled ===
                                true,

                        appointment_url:
                            body.appointment_url ||
                            null,

                        scopus_url:
                            body.scopus_url ||
                            null,

                        profile_image_path:
                            imagePath,

                        profile_image_url:
                            imageUrl,

                        education:
                            body.education ||
                            null,

                        expertise:
                            body.expertise ||
                            null,

                        biography:
                            body.biography ||
                            null,

                        is_active:
                            body.is_active !==
                            "false",

                        sort_order:
                            Number(
                                body.sort_order
                            ) || 0

                    })
                    .select()
                    .single();


            if (error) {

                if (imagePath) {

                    await deleteStorageFile(
                        imagePath
                    );

                }

                throw error;

            }


            return res.status(
                201
            ).json({

                success:
                    true,

                message:
                    "เพิ่มบุคลากรสำเร็จ",

                data

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "เพิ่มบุคลากรไม่สำเร็จ"

            });

        }

    }
);


/* =====================================================
   UPDATE PERSONNEL
===================================================== */

app.put(
    "/api/personnel/:id",

    authMiddleware,

    upload.single("image"),

    async (
        req: AuthRequest,
        res: Response
    ) => {

        try {

            const id =
                String(
                    req.params.id
                );


            const {
                data: oldData,
                error: findError
            } =
                await supabase
                    .from("personnel")
                    .select("*")
                    .eq(
                        "id",
                        id
                    )
                    .maybeSingle();


            if (findError) {

                throw findError;

            }


            if (!oldData) {

                return res.status(
                    404
                ).json({

                    success:
                        false,

                    message:
                        "ไม่พบบุคลากร"

                });

            }


            const body =
                req.body;


            const updateData:
                Record<string, any> =
                {};


            const fields = [

                "prefix",
                "first_name",
                "last_name",
                "position",
                "department",
                "phone",
                "email",
                "appointment_url",
                "scopus_url",
                "education",
                "expertise",
                "biography"

            ];


            for (
                const field of fields
            ) {

                if (
                    body[field] !==
                    undefined
                ) {

                    updateData[field] =
                        body[field];

                }

            }


            if (
                body.appointment_enabled !==
                undefined
            ) {

                updateData.appointment_enabled =
                    body.appointment_enabled ===
                        "true" ||
                    body.appointment_enabled ===
                        true;

            }


            if (
                body.is_active !==
                undefined
            ) {

                updateData.is_active =
                    body.is_active !==
                    "false";

            }


            if (
                body.sort_order !==
                undefined
            ) {

                updateData.sort_order =
                    Number(
                        body.sort_order
                    ) || 0;

            }


            let newImagePath:
                string | null =
                null;


            if (req.file) {

                const uploaded =
                    await uploadImage(
                        req.file,
                        "personnel"
                    );


                newImagePath =
                    uploaded.path;


                updateData.profile_image_path =
                    uploaded.path;


                updateData.profile_image_url =
                    uploaded.url;

            }


            const {
                data,
                error
            } =
                await supabase
                    .from("personnel")
                    .update(
                        updateData
                    )
                    .eq(
                        "id",
                        id
                    )
                    .select()
                    .single();


            if (error) {

                if (newImagePath) {

                    await deleteStorageFile(
                        newImagePath
                    );

                }

                throw error;

            }


            if (
                newImagePath &&
                oldData.profile_image_path
            ) {

                await deleteStorageFile(
                    oldData.profile_image_path
                );

            }


            return res.json({

                success:
                    true,

                message:
                    "แก้ไขบุคลากรสำเร็จ",

                data

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "แก้ไขบุคลากรไม่สำเร็จ"

            });

        }

    }
);


/* =====================================================
   DELETE PERSONNEL
===================================================== */

app.delete(
    "/api/personnel/:id",

    authMiddleware,

    async (
        req: AuthRequest,
        res: Response
    ) => {

        try {

            const id =
                String(
                    req.params.id
                );


            const {
                data,
                error
            } =
                await supabase
                    .from("personnel")
                    .select(
                        "profile_image_path"
                    )
                    .eq(
                        "id",
                        id
                    )
                    .maybeSingle();


            if (error) {

                throw error;

            }


            if (!data) {

                return res.status(
                    404
                ).json({

                    success:
                        false,

                    message:
                        "ไม่พบบุคลากร"

                });

            }


            const {
                error: deleteError
            } =
                await supabase
                    .from("personnel")
                    .delete()
                    .eq(
                        "id",
                        id
                    );


            if (deleteError) {

                throw deleteError;

            }


            await deleteStorageFile(
                data.profile_image_path
            );


            return res.json({

                success:
                    true,

                message:
                    "ลบบุคลากรสำเร็จ"

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "ลบบุคลากรไม่สำเร็จ"

            });

        }

    }
);


/* =====================================================
   DELETE PERSONNEL IMAGE
===================================================== */

app.delete(
    "/api/personnel/:id/image",

    authMiddleware,

    async (
        req: AuthRequest,
        res: Response
    ) => {

        try {

            const id =
                String(
                    req.params.id
                );


            const {
                data,
                error
            } =
                await supabase
                    .from("personnel")
                    .select(
                        "profile_image_path"
                    )
                    .eq(
                        "id",
                        id
                    )
                    .maybeSingle();


            if (error) {

                throw error;

            }


            if (!data) {

                return res.status(
                    404
                ).json({

                    success:
                        false,

                    message:
                        "ไม่พบบุคลากร"

                });

            }


            await deleteStorageFile(
                data.profile_image_path
            );


            const {
                error: updateError
            } =
                await supabase
                    .from("personnel")
                    .update({

                        profile_image_path:
                            null,

                        profile_image_url:
                            null

                    })
                    .eq(
                        "id",
                        id
                    );


            if (updateError) {

                throw updateError;

            }


            return res.json({

                success:
                    true,

                message:
                    "ลบรูปบุคลากรสำเร็จ"

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "ลบรูปไม่สำเร็จ"

            });

        }

    }
);


/* =====================================================
   ACTIVITIES
===================================================== */


/*
GET ACTIVITIES
*/

app.get(
    "/api/activities",

    async (
        req: Request,
        res: Response
    ) => {

        try {

            const {
                data,
                error
            } =
                await supabase
                    .from("activities")
                    .select("*")
                    .eq(
                        "status",
                        "published"
                    )
                    .order(
                        "activity_date",
                        {
                            ascending:
                                false
                        }
                    );


            if (error) {

                throw error;

            }


            return res.json({

                success:
                    true,

                data

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "ไม่สามารถดึงข้อมูลกิจกรรมได้"

            });

        }

    }
);


/*
GET ACTIVITY
*/

app.get(
    "/api/activities/:id",

    async (
        req: Request,
        res: Response
    ) => {

        try {

            const id =
                String(
                    req.params.id
                );


            const {
                data,
                error
            } =
                await supabase
                    .from("activities")
                    .select("*")
                    .eq(
                        "id",
                        id
                    )
                    .maybeSingle();


            if (error) {

                throw error;

            }


            if (!data) {

                return res.status(
                    404
                ).json({

                    success:
                        false,

                    message:
                        "ไม่พบกิจกรรม"

                });

            }


            return res.json({

                success:
                    true,

                data

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "ไม่สามารถดึงข้อมูลกิจกรรมได้"

            });

        }

    }
);


/*
CREATE ACTIVITY
*/

app.post(
    "/api/activities",

    authMiddleware,

    upload.single("image"),

    async (
        req: AuthRequest,
        res: Response
    ) => {

        try {

            const body =
                req.body;


            const slug =
                makeSlug(
                    body.title ||
                    "activity"
                )
                +
                "-"
                +
                Date.now();


            let imagePath:
                string | null =
                null;


            let imageUrl:
                string | null =
                null;


            if (req.file) {

                const uploaded =
                    await uploadImage(
                        req.file,
                        "activities"
                    );


                imagePath =
                    uploaded.path;


                imageUrl =
                    uploaded.url;

            }


            const {
                data,
                error
            } =
                await supabase
                    .from("activities")
                    .insert({

                        slug,

                        activity_date:
                            body.activity_date ||
                            null,

                        activity_type:
                            body.activity_type ||
                            null,

                        title:
                            body.title ||
                            null,

                        short_description:
                            body.short_description ||
                            null,

                        description:
                            body.description ||
                            null,

                        cover_image_path:
                            imagePath,

                        cover_image_url:
                            imageUrl,

                        status:
                            body.status ||
                            "published"

                    })
                    .select()
                    .single();


            if (error) {

                if (imagePath) {

                    await deleteStorageFile(
                        imagePath
                    );

                }

                throw error;

            }


            return res.status(
                201
            ).json({

                success:
                    true,

                message:
                    "เพิ่มกิจกรรมสำเร็จ",

                data

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "เพิ่มกิจกรรมไม่สำเร็จ"

            });

        }

    }
);


/*
UPDATE ACTIVITY
*/

app.put(
    "/api/activities/:id",

    authMiddleware,

    upload.single("image"),

    async (
        req: AuthRequest,
        res: Response
    ) => {

        try {

            const id =
                String(
                    req.params.id
                );


            const {
                data: oldData,
                error: findError
            } =
                await supabase
                    .from("activities")
                    .select("*")
                    .eq(
                        "id",
                        id
                    )
                    .maybeSingle();


            if (findError) {

                throw findError;

            }


            if (!oldData) {

                return res.status(
                    404
                ).json({

                    success:
                        false,

                    message:
                        "ไม่พบกิจกรรม"

                });

            }


            const body =
                req.body;


            const updateData:
                Record<string, any> =
                {};


            const fields = [

                "activity_date",
                "activity_type",
                "title",
                "short_description",
                "description",
                "status"

            ];


            for (
                const field of fields
            ) {

                if (
                    body[field] !==
                    undefined
                ) {

                    updateData[field] =
                        body[field];

                }

            }


            let newImagePath:
                string | null =
                null;


            if (req.file) {

                const uploaded =
                    await uploadImage(
                        req.file,
                        "activities"
                    );


                newImagePath =
                    uploaded.path;


                updateData.cover_image_path =
                    uploaded.path;


                updateData.cover_image_url =
                    uploaded.url;

            }


            const {
                data,
                error
            } =
                await supabase
                    .from("activities")
                    .update(
                        updateData
                    )
                    .eq(
                        "id",
                        id
                    )
                    .select()
                    .single();


            if (error) {

                if (newImagePath) {

                    await deleteStorageFile(
                        newImagePath
                    );

                }

                throw error;

            }


            if (
                newImagePath &&
                oldData.cover_image_path
            ) {

                await deleteStorageFile(
                    oldData.cover_image_path
                );

            }


            return res.json({

                success:
                    true,

                message:
                    "แก้ไขกิจกรรมสำเร็จ",

                data

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "แก้ไขกิจกรรมไม่สำเร็จ"

            });

        }

    }
);


/*
DELETE ACTIVITY
*/

app.delete(
    "/api/activities/:id",

    authMiddleware,

    async (
        req: AuthRequest,
        res: Response
    ) => {

        try {

            const id =
                String(
                    req.params.id
                );


            const {
                data,
                error
            } =
                await supabase
                    .from("activities")
                    .select(
                        "cover_image_path"
                    )
                    .eq(
                        "id",
                        id
                    )
                    .maybeSingle();


            if (error) {

                throw error;

            }


            if (!data) {

                return res.status(
                    404
                ).json({

                    success:
                        false,

                    message:
                        "ไม่พบกิจกรรม"

                });

            }


            const {
                error: deleteError
            } =
                await supabase
                    .from("activities")
                    .delete()
                    .eq(
                        "id",
                        id
                    );


            if (deleteError) {

                throw deleteError;

            }


            await deleteStorageFile(
                data.cover_image_path
            );


            return res.json({

                success:
                    true,

                message:
                    "ลบกิจกรรมสำเร็จ"

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "ลบกิจกรรมไม่สำเร็จ"

            });

        }

    }
);


/*
DELETE ACTIVITY IMAGE
*/

app.delete(
    "/api/activities/:id/image",

    authMiddleware,

    async (
        req: AuthRequest,
        res: Response
    ) => {

        try {

            const id =
                String(
                    req.params.id
                );


            const {
                data,
                error
            } =
                await supabase
                    .from("activities")
                    .select(
                        "cover_image_path"
                    )
                    .eq(
                        "id",
                        id
                    )
                    .maybeSingle();


            if (error) {

                throw error;

            }


            if (!data) {

                return res.status(
                    404
                ).json({

                    success:
                        false,

                    message:
                        "ไม่พบกิจกรรม"

                });

            }


            await deleteStorageFile(
                data.cover_image_path
            );


            const {
                error: updateError
            } =
                await supabase
                    .from("activities")
                    .update({

                        cover_image_path:
                            null,

                        cover_image_url:
                            null

                    })
                    .eq(
                        "id",
                        id
                    );


            if (updateError) {

                throw updateError;

            }


            return res.json({

                success:
                    true,

                message:
                    "ลบรูปกิจกรรมสำเร็จ"

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "ลบรูปไม่สำเร็จ"

            });

        }

    }
);


/* =====================================================
   NEWS
===================================================== */


/*
GET NEWS
*/

app.get(
    "/api/news",

    async (
        req: Request,
        res: Response
    ) => {

        try {

            const {
                data,
                error
            } =
                await supabase
                    .from("news")
                    .select("*")
                    .eq(
                        "status",
                        "published"
                    )
                    .order(
                        "news_date",
                        {
                            ascending:
                                false
                        }
                    );


            if (error) {

                throw error;

            }


            return res.json({

                success:
                    true,

                data

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "ไม่สามารถดึงข้อมูลข่าวสารได้"

            });

        }

    }
);

/* =====================================================
   GET NEWS BY SLUG
===================================================== */

app.get(
    "/api/news/slug/:slug",

    async (
        req: Request,
        res: Response
    ) => {

        try {

            const rawSlug =
                req.params.slug;

            const slug =
                decodeURIComponent(
                    Array.isArray(
                        rawSlug
                    )
                        ? rawSlug[0]
                        : rawSlug
                ).trim();

            console.log(
                "GET NEWS BY SLUG:",
                slug
            );

            const {
                data,
                error
            } =
                await supabase
                    .from("news")
                    .select("*")
                    .eq(
                        "slug",
                        slug
                    )
                    .eq(
                        "status",
                        "published"
                    )
                    .maybeSingle();

            if (error) {

                console.error(
                    "Get news by slug error:",
                    error
                );

                return res.status(
                    500
                ).json({
                    success: false,
                    message:
                        "ไม่สามารถโหลดข้อมูลข่าวสารได้",
                    error:
                        error.message
                });

            }

            if (!data) {

                return res.status(
                    404
                ).json({
                    success: false,
                    message:
                        "ไม่พบข่าวสาร",
                    slug
                });

            }

            return res.json({

                success:
                    true,

                data

            });

        } catch (error) {

            console.error(
                "Get news by slug error:",
                error
            );

            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "เกิดข้อผิดพลาดในการโหลดข่าวสาร"

            });

        }

    }
);

/*
GET NEWS BY ID
*/

app.get(
    "/api/news/:id",

    async (
        req: Request,
        res: Response
    ) => {

        try {

            const id =
                String(
                    req.params.id
                );


            const {
                data,
                error
            } =
                await supabase
                    .from("news")
                    .select("*")
                    .eq(
                        "id",
                        id
                    )
                    .maybeSingle();


            if (error) {

                throw error;

            }


            if (!data) {

                return res.status(
                    404
                ).json({

                    success:
                        false,

                    message:
                        "ไม่พบข่าวสาร"

                });

            }


            return res.json({

                success:
                    true,

                data

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "ไม่สามารถดึงข้อมูลข่าวสารได้"

            });

        }

    }
);


/*
CREATE NEWS
*/

app.post(
    "/api/news",

    authMiddleware,

    upload.single("image"),

    async (
        req: AuthRequest,
        res: Response
    ) => {

        try {

            const body =
                req.body;


            const slug =
                makeSlug(
                    body.title ||
                    "news"
                )
                +
                "-"
                +
                Date.now();


            let imagePath:
                string | null =
                null;


            let imageUrl:
                string | null =
                null;


            if (req.file) {

                const uploaded =
                    await uploadImage(
                        req.file,
                        "news"
                    );


                imagePath =
                    uploaded.path;


                imageUrl =
                    uploaded.url;

            }


            const {
                data,
                error
            } =
                await supabase
                    .from("news")
                    .insert({

                        slug,

                        news_date:
                            body.news_date ||
                            null,

                        category:
                            body.category ||
                            null,

                        title:
                            body.title ||
                            null,

                        short_description:
                            body.short_description ||
                            null,

                        description:
                            body.description ||
                            null,

                        cover_image_path:
                            imagePath,

                        cover_image_url:
                            imageUrl,

                        status:
                            body.status ||
                            "published"

                    })
                    .select()
                    .single();


            if (error) {

                if (imagePath) {

                    await deleteStorageFile(
                        imagePath
                    );

                }

                throw error;

            }


            return res.status(
                201
            ).json({

                success:
                    true,

                message:
                    "เพิ่มข่าวสารสำเร็จ",

                data

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "เพิ่มข่าวสารไม่สำเร็จ"

            });

        }

    }
);


/*
UPDATE NEWS
*/

app.put(
    "/api/news/:id",

    authMiddleware,

    upload.single("image"),

    async (
        req: AuthRequest,
        res: Response
    ) => {

        try {

            const id =
                String(
                    req.params.id
                );


            const {
                data: oldData,
                error: findError
            } =
                await supabase
                    .from("news")
                    .select("*")
                    .eq(
                        "id",
                        id
                    )
                    .maybeSingle();


            if (findError) {

                throw findError;

            }


            if (!oldData) {

                return res.status(
                    404
                ).json({

                    success:
                        false,

                    message:
                        "ไม่พบข่าวสาร"

                });

            }


            const body =
                req.body;


            const updateData:
                Record<string, any> =
                {};


            const fields = [

                "news_date",
                "category",
                "title",
                "short_description",
                "description",
                "status"

            ];


            for (
                const field of fields
            ) {

                if (
                    body[field] !==
                    undefined
                ) {

                    updateData[field] =
                        body[field];

                }

            }


            let newImagePath:
                string | null =
                null;


            if (req.file) {

                const uploaded =
                    await uploadImage(
                        req.file,
                        "news"
                    );


                newImagePath =
                    uploaded.path;


                updateData.cover_image_path =
                    uploaded.path;


                updateData.cover_image_url =
                    uploaded.url;

            }


            const {
                data,
                error
            } =
                await supabase
                    .from("news")
                    .update(
                        updateData
                    )
                    .eq(
                        "id",
                        id
                    )
                    .select()
                    .single();


            if (error) {

                if (newImagePath) {

                    await deleteStorageFile(
                        newImagePath
                    );

                }

                throw error;

            }


            if (
                newImagePath &&
                oldData.cover_image_path
            ) {

                await deleteStorageFile(
                    oldData.cover_image_path
                );

            }


            return res.json({

                success:
                    true,

                message:
                    "แก้ไขข่าวสารสำเร็จ",

                data

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "แก้ไขข่าวสารไม่สำเร็จ"

            });

        }

    }
);


/*
DELETE NEWS
*/

app.delete(
    "/api/news/:id",

    authMiddleware,

    async (
        req: AuthRequest,
        res: Response
    ) => {

        try {

            const id =
                String(
                    req.params.id
                );


            const {
                data,
                error
            } =
                await supabase
                    .from("news")
                    .select(
                        "cover_image_path"
                    )
                    .eq(
                        "id",
                        id
                    )
                    .maybeSingle();


            if (error) {

                throw error;

            }


            if (!data) {

                return res.status(
                    404
                ).json({

                    success:
                        false,

                    message:
                        "ไม่พบข่าวสาร"

                });

            }


            const {
                error: deleteError
            } =
                await supabase
                    .from("news")
                    .delete()
                    .eq(
                        "id",
                        id
                    );


            if (deleteError) {

                throw deleteError;

            }


            await deleteStorageFile(
                data.cover_image_path
            );


            return res.json({

                success:
                    true,

                message:
                    "ลบข่าวสารสำเร็จ"

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "ลบข่าวสารไม่สำเร็จ"

            });

        }

    }
);


/*
DELETE NEWS IMAGE
*/

app.delete(
    "/api/news/:id/image",

    authMiddleware,

    async (
        req: AuthRequest,
        res: Response
    ) => {

        try {

            const id =
                String(
                    req.params.id
                );


            const {
                data,
                error
            } =
                await supabase
                    .from("news")
                    .select(
                        "cover_image_path"
                    )
                    .eq(
                        "id",
                        id
                    )
                    .maybeSingle();


            if (error) {

                throw error;

            }


            if (!data) {

                return res.status(
                    404
                ).json({

                    success:
                        false,

                    message:
                        "ไม่พบข่าวสาร"

                });

            }


            await deleteStorageFile(
                data.cover_image_path
            );


            const {
                error: updateError
            } =
                await supabase
                    .from("news")
                    .update({

                        cover_image_path:
                            null,

                        cover_image_url:
                            null

                    })
                    .eq(
                        "id",
                        id
                    );


            if (updateError) {

                throw updateError;

            }


            return res.json({

                success:
                    true,

                message:
                    "ลบรูปข่าวสารสำเร็จ"

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                message:
                    "ลบรูปไม่สำเร็จ"

            });

        }

    }
);


/* =====================================================
   TEST SUPABASE
===================================================== */

app.get(
    "/api/test-supabase",

    async (
        req: Request,
        res: Response
    ) => {

        try {

            const {
                data,
                error
            } =
                await supabase
                    .from("admins")
                    .select(
                        "id, username, is_active"
                    )
                    .limit(5);


            if (error) {

                console.error(
                    "Supabase Error:",
                    error
                );


                return res.status(
                    500
                ).json({

                    success:
                        false,

                    connected:
                        false,

                    message:
                        "เชื่อมต่อ Supabase ไม่สำเร็จ",

                    error:
                        error.message

                });

            }


            return res.json({

                success:
                    true,

                connected:
                    true,

                message:
                    "เชื่อมต่อ Supabase สำเร็จ",

                data

            });


        } catch (error) {

            console.error(error);


            return res.status(
                500
            ).json({

                success:
                    false,

                connected:
                    false,

                message:
                    "เกิดข้อผิดพลาดในการเชื่อมต่อ Supabase"

            });

        }

    }
);


/* =====================================================
   404
===================================================== */

app.use(

    (
        req: Request,
        res: Response
    ) => {

        return res.status(
            404
        ).json({

            success:
                false,

            message:
                "ไม่พบ API นี้",

            path:
                req.originalUrl

        });

    }

);


/* =====================================================
   START SERVER
===================================================== */

app.listen(

    PORT,

    () => {

        console.log("");

        console.log(
            "======================================"
        );

        console.log(
            " ADS API"
        );

        console.log(
            "======================================"
        );

        console.log(
            ` Server: http://localhost:${PORT}`
        );

        console.log(
            " Login : POST /api/auth/login"
        );

        console.log(
            " Personnel Slug : GET /api/personnel/slug/:slug"
        );

        console.log(
            "======================================"
        );

        console.log("");

    }

);
