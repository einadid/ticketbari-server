// index.js
const express = require('express');
const cors = require('cors');
const { MongoClient, ServerApiVersion, ObjectId } = require('mongodb');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
require('dotenv').config();

const app = express();
const port = process.env.PORT || 5000;

// Middleware
app.use(cors({
  origin: [
    'http://localhost:5173',
    'http://localhost:5174',
    // আপনার production URL এখানে add করবেন
  ],
  credentials: true
}));
app.use(express.json());
app.use(cookieParser());

// MongoDB Connection
const uri = process.env.MONGODB_URI;
const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  }
});

// JWT Verify Middleware
const verifyToken = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  
  if (!token) {
    return res.status(401).send({ message: 'Unauthorized access' });
  }
  
  jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
    if (err) {
      return res.status(401).send({ message: 'Unauthorized access' });
    }
    req.user = decoded;
    next();
  });
};

// Verify Admin Middleware
const verifyAdmin = async (req, res, next) => {
  const email = req.user.email;
  const user = await usersCollection.findOne({ email });
  
  if (user?.role !== 'admin') {
    return res.status(403).send({ message: 'Forbidden access' });
  }
  next();
};

// Verify Vendor Middleware
const verifyVendor = async (req, res, next) => {
  const email = req.user.email;
  const user = await usersCollection.findOne({ email });
  
  if (user?.role !== 'vendor') {
    return res.status(403).send({ message: 'Forbidden access' });
  }
  next();
};

async function run() {
  try {
    await client.connect();
    
    // Collections
    const database = client.db('ticketbariDB');
    const usersCollection = database.collection('users');
    const ticketsCollection = database.collection('tickets');
    const bookingsCollection = database.collection('bookings');
    const paymentsCollection = database.collection('payments');

    // ============== AUTH ROUTES ==============
    
    // Generate JWT Token
    app.post('/api/auth/jwt', async (req, res) => {
      const user = req.body;
      const token = jwt.sign(user, process.env.JWT_SECRET, { 
        expiresIn: '7d' 
      });
      res.send({ token });
    });

    // Save User to Database
    app.post('/api/users', async (req, res) => {
      const user = req.body;
      const query = { email: user.email };
      const existingUser = await usersCollection.findOne(query);
      
      if (existingUser) {
        return res.send({ message: 'User already exists', insertedId: null });
      }
      
      const result = await usersCollection.insertOne({
        ...user,
        role: 'user',
        createdAt: new Date()
      });
      res.send(result);
    });

    // Get User Role
    app.get('/api/users/role/:email', verifyToken, async (req, res) => {
      const email = req.params.email;
      
      if (email !== req.user.email) {
        return res.status(403).send({ message: 'Forbidden access' });
      }
      
      const user = await usersCollection.findOne({ email });
      res.send({ role: user?.role || 'user' });
    });

    // Get User Profile
    app.get('/api/users/profile/:email', verifyToken, async (req, res) => {
      const email = req.params.email;
      const user = await usersCollection.findOne({ email });
      res.send(user);
    });

    // ============== USER MANAGEMENT (ADMIN) ==============
    
    // Get All Users
    app.get('/api/admin/users', verifyToken, verifyAdmin, async (req, res) => {
      const users = await usersCollection.find().toArray();
      res.send(users);
    });

    // Make Admin
    app.patch('/api/admin/users/make-admin/:id', verifyToken, verifyAdmin, async (req, res) => {
      const id = req.params.id;
      const result = await usersCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { role: 'admin' } }
      );
      res.send(result);
    });

    // Make Vendor
    app.patch('/api/admin/users/make-vendor/:id', verifyToken, verifyAdmin, async (req, res) => {
      const id = req.params.id;
      const result = await usersCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { role: 'vendor' } }
      );
      res.send(result);
    });

    // Mark as Fraud
    app.patch('/api/admin/users/mark-fraud/:id', verifyToken, verifyAdmin, async (req, res) => {
      const id = req.params.id;
      const user = await usersCollection.findOne({ _id: new ObjectId(id) });
      
      if (user.role !== 'vendor') {
        return res.status(400).send({ message: 'Only vendors can be marked as fraud' });
      }
      
      // Update user
      await usersCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { isFraud: true } }
      );
      
      // Hide all tickets by this vendor
      await ticketsCollection.updateMany(
        { vendorEmail: user.email },
        { $set: { isHidden: true } }
      );
      
      res.send({ message: 'Vendor marked as fraud' });
    });

    // ============== TICKET ROUTES ==============
    
    // Add Ticket (Vendor)
    app.post('/api/vendor/tickets', verifyToken, verifyVendor, async (req, res) => {
      const ticket = {
        ...req.body,
        verificationStatus: 'pending',
        isAdvertised: false,
        isHidden: false,
        createdAt: new Date()
      };
      const result = await ticketsCollection.insertOne(ticket);
      res.send(result);
    });

    // Get Vendor's Tickets
    app.get('/api/vendor/tickets/:email', verifyToken, verifyVendor, async (req, res) => {
      const email = req.params.email;
      const tickets = await ticketsCollection.find({ vendorEmail: email }).toArray();
      res.send(tickets);
    });

    // Update Ticket
    app.patch('/api/vendor/tickets/:id', verifyToken, verifyVendor, async (req, res) => {
      const id = req.params.id;
      const updateData = req.body;
      delete updateData._id;
      
      const result = await ticketsCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: updateData }
      );
      res.send(result);
    });

    // Delete Ticket
    app.delete('/api/vendor/tickets/:id', verifyToken, verifyVendor, async (req, res) => {
      const id = req.params.id;
      const result = await ticketsCollection.deleteOne({ _id: new ObjectId(id) });
      res.send(result);
    });

    // Get All Approved Tickets (Public - with pagination, search, filter, sort)
    app.get('/api/tickets', async (req, res) => {
      const page = parseInt(req.query.page) || 1;
      const limit = parseInt(req.query.limit) || 9;
      const skip = (page - 1) * limit;
      
      const search = req.query.search || '';
      const transportType = req.query.transport || '';
      const sortBy = req.query.sort || '';
      
      let query = { 
        verificationStatus: 'approved',
        isHidden: false
      };
      
      // Search by location
      if (search) {
        query.$or = [
          { from: { $regex: search, $options: 'i' } },
          { to: { $regex: search, $options: 'i' } }
        ];
      }
      
      // Filter by transport type
      if (transportType) {
        query.transportType = transportType;
      }
      
      // Sort
      let sortOptions = {};
      if (sortBy === 'priceLowToHigh') {
        sortOptions.price = 1;
      } else if (sortBy === 'priceHighToLow') {
        sortOptions.price = -1;
      } else {
        sortOptions.createdAt = -1;
      }
      
      const tickets = await ticketsCollection
        .find(query)
        .sort(sortOptions)
        .skip(skip)
        .limit(limit)
        .toArray();
        
      const total = await ticketsCollection.countDocuments(query);
      
      res.send({
        tickets,
        totalPages: Math.ceil(total / limit),
        currentPage: page,
        total
      });
    });

    // Get Latest 6-8 Tickets
    app.get('/api/tickets/latest', async (req, res) => {
      const tickets = await ticketsCollection
        .find({ 
          verificationStatus: 'approved',
          isHidden: false
        })
        .sort({ createdAt: -1 })
        .limit(8)
        .toArray();
      res.send(tickets);
    });

    // Get Advertised Tickets (exactly 6)
    app.get('/api/tickets/advertised', async (req, res) => {
      const tickets = await ticketsCollection
        .find({ 
          isAdvertised: true,
          verificationStatus: 'approved',
          isHidden: false
        })
        .limit(6)
        .toArray();
      res.send(tickets);
    });

    // Get Single Ticket Details
    app.get('/api/tickets/:id', async (req, res) => {
      const id = req.params.id;
      const ticket = await ticketsCollection.findOne({ _id: new ObjectId(id) });
      res.send(ticket);
    });

    // ============== ADMIN TICKET MANAGEMENT ==============
    
    // Get All Tickets for Admin
    app.get('/api/admin/tickets', verifyToken, verifyAdmin, async (req, res) => {
      const tickets = await ticketsCollection.find().toArray();
      res.send(tickets);
    });

    // Approve Ticket
    app.patch('/api/admin/tickets/approve/:id', verifyToken, verifyAdmin, async (req, res) => {
      const id = req.params.id;
      const result = await ticketsCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { verificationStatus: 'approved' } }
      );
      res.send(result);
    });

    // Reject Ticket
    app.patch('/api/admin/tickets/reject/:id', verifyToken, verifyAdmin, async (req, res) => {
      const id = req.params.id;
      const result = await ticketsCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { verificationStatus: 'rejected' } }
      );
      res.send(result);
    });

    // Toggle Advertise
    app.patch('/api/admin/tickets/advertise/:id', verifyToken, verifyAdmin, async (req, res) => {
      const id = req.params.id;
      const ticket = await ticketsCollection.findOne({ _id: new ObjectId(id) });
      
      // Check if trying to advertise
      if (!ticket.isAdvertised) {
        const advertisedCount = await ticketsCollection.countDocuments({ isAdvertised: true });
        if (advertisedCount >= 6) {
          return res.status(400).send({ message: 'Cannot advertise more than 6 tickets' });
        }
      }
      
      const result = await ticketsCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { isAdvertised: !ticket.isAdvertised } }
      );
      res.send(result);
    });

    // ============== BOOKING ROUTES ==============
    
    // Create Booking
    app.post('/api/bookings', verifyToken, async (req, res) => {
      const booking = {
        ...req.body,
        status: 'pending',
        createdAt: new Date()
      };
      const result = await bookingsCollection.insertOne(booking);
      res.send(result);
    });

    // Get User's Bookings
    app.get('/api/bookings/user/:email', verifyToken, async (req, res) => {
      const email = req.params.email;
      const bookings = await bookingsCollection
        .find({ userEmail: email })
        .sort({ createdAt: -1 })
        .toArray();
      res.send(bookings);
    });

    // Get Vendor's Requested Bookings
    app.get('/api/bookings/vendor/:email', verifyToken, verifyVendor, async (req, res) => {
      const email = req.params.email;
      const bookings = await bookingsCollection
        .find({ vendorEmail: email })
        .sort({ createdAt: -1 })
        .toArray();
      res.send(bookings);
    });

    // Accept Booking
    app.patch('/api/bookings/accept/:id', verifyToken, verifyVendor, async (req, res) => {
      const id = req.params.id;
      const result = await bookingsCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { status: 'accepted' } }
      );
      res.send(result);
    });

    // Reject Booking
    app.patch('/api/bookings/reject/:id', verifyToken, verifyVendor, async (req, res) => {
      const id = req.params.id;
      const result = await bookingsCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { status: 'rejected' } }
      );
      res.send(result);
    });

    // ============== PAYMENT ROUTES ==============
    
    // Create Payment Intent
    app.post('/api/create-payment-intent', verifyToken, async (req, res) => {
      const { amount } = req.body;
      const amountInCents = parseInt(amount * 100);
      
      const paymentIntent = await stripe.paymentIntents.create({
        amount: amountInCents,
        currency: 'usd',
        payment_method_types: ['card']
      });
      
      res.send({ clientSecret: paymentIntent.client_secret });
    });

    // Save Payment
    app.post('/api/payments', verifyToken, async (req, res) => {
      const payment = req.body;
      
      // Save payment
      const paymentResult = await paymentsCollection.insertOne({
        ...payment,
        createdAt: new Date()
      });
      
      // Update booking status
      await bookingsCollection.updateOne(
        { _id: new ObjectId(payment.bookingId) },
        { $set: { status: 'paid' } }
      );
      
      // Reduce ticket quantity
      const booking = await bookingsCollection.findOne({ 
        _id: new ObjectId(payment.bookingId) 
      });
      
      await ticketsCollection.updateOne(
        { _id: new ObjectId(booking.ticketId) },
        { $inc: { ticketQuantity: -booking.bookingQuantity } }
      );
      
      res.send(paymentResult);
    });

    // Get User's Transactions
    app.get('/api/payments/user/:email', verifyToken, async (req, res) => {
      const email = req.params.email;
      const payments = await paymentsCollection
        .find({ userEmail: email })
        .sort({ createdAt: -1 })
        .toArray();
      res.send(payments);
    });

    // Get Vendor Revenue Stats
    app.get('/api/vendor/revenue/:email', verifyToken, verifyVendor, async (req, res) => {
      const email = req.params.email;
      
      // Get all paid bookings for this vendor
      const paidBookings = await bookingsCollection
        .find({ vendorEmail: email, status: 'paid' })
        .toArray();
      
      const totalRevenue = paidBookings.reduce((sum, booking) => sum + booking.totalPrice, 0);
      const totalTicketsSold = paidBookings.reduce((sum, booking) => sum + booking.bookingQuantity, 0);
      
      const totalTicketsAdded = await ticketsCollection.countDocuments({ vendorEmail: email });
      
      res.send({
        totalRevenue,
        totalTicketsSold,
        totalTicketsAdded,
        revenueByMonth: [] // আপনি চাইলে month wise data calculate করতে পারেন
      });
    });

    // Root Route
    app.get('/', (req, res) => {
      res.send('TicketBari Server is Running! 🚀');
    });

    console.log("Successfully connected to MongoDB!");
    
  } catch (error) {
    console.error(error);
  }
}

run().catch(console.dir);

app.listen(port, () => {
  console.log(`Server is running on port ${port}`);
});