import express from "express";
import  Jwt from "jsonwebtoken";
import bcrypt from "bcrypt";
import {JWT_SECRET} from "@repo/backend-common/config"
import { middleware } from "./middleware";
import {CreateUserSchema,SigninSchema,CreateRoomSchema} from "@repo/common/types";
import { prismaClient } from "@repo/db/client";
import {Request, Response} from "express";
const app = express();
app.use(express.json());
app.post('/signup',async (req,res) => {

   const parsedData = CreateUserSchema.safeParse(req.body);
    if(!parsedData.success){
       console.log(parsedData.error);
       res.json({
          messages:"Incorrect inputs"
       })
       return;
    }
    try{
      const hashedPassword = await bcrypt.hash(parsedData.data.password,10);

      const user = await prismaClient.user.create({
        data:{
          email:parsedData.data?.username,
          password:hashedPassword,
          name:parsedData.data.name
        }

      })
       res.status(201).json({
        userId: user.id
       })
    }
    catch(e){
         res.status(409).json({
           message:"User already exists with this email"
         })
    }
})
//@ts-ignore
app.post('/signin', async (req:Request,res:Response) => {
  const parsedData = SigninSchema.safeParse(req.body);
  if(!parsedData.success){
    return res.status(400).json({
        message:"Incorrect inputs"
     })
   }
  const user = await prismaClient.user.findFirst({
   where:{
      email:parsedData.data.username
   }
  })
  if(!user || !(await bcrypt.compare(parsedData.data.password,user.password))){
    return res.status(403).json({
      message:"Incorrect credentials"
    })
  }  
   const token =  Jwt.sign({
        userId:user.id
    },JWT_SECRET);

    res.json({
       token
     })
})
//@ts-ignore 
app.post('/room',middleware, async (req,res) => {
//db call
    const parsedData = CreateRoomSchema.safeParse(req.body);
    if(!parsedData.success){
     return res.status(400).json({
      messages:"Incorrect inputs"
     })
    }
    //@ts-ignore:fix it
    const userId = req.userId;
    try{
      const room = await prismaClient.room.create({
         data:{
            slug: parsedData.data.name,
            adminId:userId
         }
       })
       
       res.json({
          roomId: room.id
       })
    }catch(e){
      res.status(411).json({
         message:"Room already exists with this name"
      })
    }
   
})
app.listen(3001);