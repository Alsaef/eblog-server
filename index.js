const express = require('express')
const bcrypt = require('bcrypt');
const cors = require('cors');
const cookieParser = require('cookie-parser')
const app = express()
require('dotenv').config()
const jwt = require('jsonwebtoken');
const port = process.env.PORT || 3000
app.use(express.json())
app.use(cors({

  origin: ['http://localhost:5173'],

  credentials: true,

}))
app.use(cookieParser())
 const verifyToken = (req, res, next) => {


      try {
        const token = req?.cookies?.eBookToken; // cookie থেকে token নেওয়া হচ্ছে

        if (!token) {
          return res.status(401).send({ message: 'unauthorized access' });
        }
        const decoded = jwt.verify(token, process.env.SecretToken);
        req.user = decoded;
        next();
      } catch (err) {
        return res.status(401).send({ message: 'unauthorized access' });
      }
    };




const { MongoClient, ServerApiVersion } = require('mongodb');
const uri = `mongodb+srv://${process.env.DB}:${process.env.password}@cluster0.hwuf8vx.mongodb.net/?retryWrites=true&w=majority&appName=Cluster0`;

// Create a MongoClient with a MongoClientOptions object to set the Stable API version
const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  }
});

async function run() {
  try {
    // Connect the client to the server	(optional starting in v4.7)
    await client.connect();


   

    const DB = client.db('eblogsDB')

    const adminCollection = DB.collection('admin')


    app.post('/api/adminregister', async (req, res) => {


      try {

        const { email, password } = req.body;

        const exist = await adminCollection.findOne({ email: email })

        if (exist) {
          return res.status(400).json({ message: 'This Account is existing' })
        }

        const hashPassword = await bcrypt.hash(password, 10)

        const user = {
          email: email,
          password: hashPassword
        }

        await adminCollection.insertOne(user)
        res.status(200).json({ message: 'user registation successful', status: true })

      } catch (error) {
        console.log(error);
        res.status(500).json({ message: 'server error', status: false })
      }

    })


    app.post('/api/login', async (req, res) => {
      try {
        const { email, password } = req.body;

        const user = await adminCollection.findOne({ email: email })
        const isPassword = await bcrypt.compare(password, user.password)

        if (!user.email) {
          return res.status(400).json({ message: 'Invalid Email' })
        }


        if (!isPassword) {
          return res.status(400).json({ message: 'Invalid Password' })
        }


        const token = jwt.sign({ id: user._id, role: user.role, email: user.email, }, process.env.SecretToken, { expiresIn: '7h' })
        
        res.cookie('eBookToken', token, {
          httpOnly: true,
          secure: false,
          maxAge: 100 * 24 * 60 * 60 * 1000,
          sameSite: 'lax'
        })
        res.status(200).json({ message: 'admin login successful', status: true })




      } catch (error) {
        console.log(error);
        res.status(500).json({ message: 'server error', status: false })
      }
    })


    app.get('/api/me',verifyToken,async(req,res)=>{
      res.json({ id: req.user.id, role: req.user.role, email: req.user.email, })
    })

    app.post('/api/logout',(req,res)=>{
      res.clearCookie('eBookToken')

      res.status(200).json({message:'logout'})
    })


    // Send a ping to confirm a successful connection
    await client.db("admin").command({ ping: 1 });
    console.log("Pinged your deployment. You successfully connected to MongoDB!");
  } finally {
    // Ensures that the client will close when you finish/error
    // await client.close();
  }
}
run().catch(console.dir);


app.get('/', (req, res) => {
  res.send('Hello World!')
})

app.listen(port, () => {
  console.log(`Example app listening on port ${port}`)
})
