import { detectarActividadSospechosa } from './log-api.js';
import express from 'express';

const app = express(); 
const port = 3000; 

app.get('/api/login', (req, res) => {
});

app.get('/api/admin', (req, res) => {
});


app.listen(port, () => {
    console.log(`http://localhost:${port}`);
}); 
