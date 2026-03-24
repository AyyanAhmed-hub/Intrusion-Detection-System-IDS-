#include<iostream>      // For input/output
#include<string>        // For string handling
#include<fstream>       // For file operations
using namespace std;

// Linked list node to store logs
class Logs{
public:
    string type;        // Event type (LOGIN_FAIL, SQL_PAYLOAD, etc.)
    string data;        // Extra data or payload
    string ip;          // Source IP address
    int timestamp;      // Logical time of event
    Logs* next;         // Pointer to next log

    // Constructor to initialize log node
    Logs(string t,string d,string i,int ts){
        type=t;
        data=d;
        ip=i;
        timestamp=ts;
        next=NULL;      // Initially no next node
    }

    // Insert log at end to maintain arrival order
    void insert_Logs_AT_End(Logs** head,string t,string d,string i,int ts){
        Logs* n=new Logs(t,d,i,ts);
        if(*head==NULL){
            *head=n;    // First log
            return;
        }
        Logs* temp=*head;
        while(temp->next!=NULL)
        {
            temp=temp->next;
        }
        temp->next=n;   // Attach at end
    }

    // Display all stored logs
    void Display_All_Logs(Logs* head){
    cout<<"\n========================================\n";
    cout<<"            INTRUSION LOGS\n";
    cout<<"========================================\n";
    cout<<" TYPE          DATA        IP               TIME\n";
    cout<<"----------------------------------------\n";

    while(head!=NULL){
        cout<<" "<<head->type;
        for(int i=head->type.length(); i<14; i++)
            cout<<" ";

        cout<<head->data;
        for(int i=head->data.length(); i<12; i++)
            cout<<" ";

        cout<<head->ip;
        for(int i=head->ip.length(); i<17; i++)
            cout<<" ";

        cout<<"T:"<<head->timestamp<<endl;

        head=head->next;    // Move to next log
    }

    cout<<"========================================\n";
}

    // Count total logs in linked list
    int Count_Total_Logs(Logs* head){
        int c=0;
        while(head!=NULL){
            c++;
            head=head->next;
        }
        return c;
    }
};

// Stack used for SQL injection detection
class Stack{
    string arr[100];    // Stack storage
    int top;
public:
    Stack()
    {
        top=-1;         // Stack empty initially
    }
    bool isEmpty()
    {
        return top==-1;
    }
    void push(string v)
    {
        arr[++top]=v;   // Push token
    }
    string pop()
    {
        return arr[top--];  // Pop token
    }
};

// Queue node for pending log processing
class QueueNode{
public:
    string type;
    string data;
    string ip;
    int timestamp;
    QueueNode* next;
    QueueNode(string t,string d,string i,int ts){
        type=t;
        data=d;
        ip=i;
        timestamp=ts;
        next=NULL;
    }
};

// Queue to process logs in FIFO order
class Queue{
    QueueNode* front;
    QueueNode* rear;
public:
    Queue(){front=rear=NULL;}
    bool isEmpty()
    {
        return front==NULL;
    }
    // Add log to queue
    void enqueue(string t,string d,string i,int ts){
        QueueNode* n=new QueueNode(t,d,i,ts);
        if(rear==NULL){
            front=rear=n;
            return;
        }
        rear->next=n;
        rear=n;
    }
    // Remove log from queue
    QueueNode* dequeue(){
        if(isEmpty()) 
        {
            return NULL;
        }
        QueueNode* temp=front;
        front=front->next;
        if(front==NULL) 
        {
            rear=NULL;
        }
        return temp;
    }
    // Display pending logs
    void display(){
        cout<<"\n========================================\n";
        cout<<"        PENDING LOGS QUEUE\n";
        cout<<"========================================\n";
        QueueNode* temp=front;
        while(temp!=NULL){
            cout<<" "<<temp->type<<" | "<<temp->ip<<" | T:"<<temp->timestamp<<endl;
            temp=temp->next;
        }
        cout<<"========================================\n";
    }
};

// Binary Search Tree for blacklist and whitelist
class BST{
public:
    string data;    // IP address
    BST* left;
    BST* right;

    BST(string d){
        data=d;
        left=right=NULL;
    }

    // Insert IP into BST
    BST* insert(BST* root,string item){
        if(root==NULL)
         {
               return new BST(item);
         }
        if(item<root->data)
        {
            root->left=insert(root->left,item);
        }
        else if(item>root->data)
        {
            root->right=insert(root->right,item);
        }
        return root;
    }

    // Search IP in BST
    bool search(BST* root,string key){
        if(root==NULL)
        {
            return false;
        }
        if(root->data==key)
        {
            return true;
        }
        if(key<root->data)
        {
            return search(root->left,key);
        }
        return search(root->right,key);
    }

    // Inorder traversal to print sorted IPs
    void inorder(BST* root){
        if(root==NULL)
        {
            return;
        }
        inorder(root->left);
        cout<<root->data<<" "<<endl;
        inorder(root->right);
    }
};

// Alert structure
struct Alert{
    int priority;       // Severity level
    string message;     // Alert message
};

// Max heap to prioritize alerts
class MaxHeap{
    Alert arr[50];
    int size;
public:
    MaxHeap(){size=0;}

    // Insert alert based on priority
    void insertAlert(int p,string msg){
        arr[size].priority=p;
        arr[size].message=msg;
        int i=size;
        size++;
        while(i!=0 && arr[(i-1)/2].priority<arr[i].priority){
            swap(arr[i],arr[(i-1)/2]);
            i=(i-1)/2;
        }
    }

    // Extract highest priority alert
    Alert extractMax(){
        Alert r=arr[0];
        arr[0]=arr[size-1];
        size--;
        int i=0;
        while(true){
            int l=2*i+1,rn=2*i+2,b=i;
            if(l<size && arr[l].priority>arr[b].priority) b=l;
            if(rn<size && arr[rn].priority>arr[b].priority) b=rn;
            if(b==i) break;
            swap(arr[i],arr[b]);
            i=b;
        }
        return r;
    }

    bool isEmpty()
    {
        return size==0;}
};

// Linked list for alert history
struct AlertHistory{
    string msg;
    AlertHistory* next;
};

// Add alert to history list
void Add_Alert_History(AlertHistory* &head,string msg){
    AlertHistory* n=new AlertHistory;
    n->msg=msg;
    n->next=head;
    head=n;
}

// SQL injection detection using stack
bool Detect_SQL_Injection(Stack &s,string payload){
    string w="";
    for(int i=0;i<payload.length();i++){
        if(payload[i]=='_'){
            s.push(w);      // Push token
            w="";
        }else
            w+=payload[i];
    }
    if(w!="") s.push(w);
    while(!s.isEmpty()){
        string t=s.pop();
        if(t=="OR"||t=="1=1"||t=="DROP")
            return true;
    }
    return false;
}

// Brute force detection logic
bool Detect_Brute_Force(Logs* head,string ip,int now){
    int c=0;
    while(head!=NULL){
        if(head->ip==ip && head->type=="LOGIN_FAIL"){
            if(now-head->timestamp<=5)
                c++;
        }
        head=head->next;
    }
    return c>=5;
}

// Port scan detection
bool Detect_Port_Scan(Logs* head,string ip,int now){
    int c=0;
    while(head!=NULL){
        if(head->ip==ip && head->type=="PORT_ACCESS"){
            if(now-head->timestamp<=6)
                c++;
        }
        head=head->next;
    }
    return c>=6;
}

// DDoS detection
bool Detect_DDoS(Logs* head,string ip,int now){
    int c=0;
    while(head!=NULL){
        if(head->ip==ip){
            if(now-head->timestamp<=20)
                c++;
        }
        head=head->next;
    }
    return c>=15;
}

// Add IP to blacklist BST
void Add_To_Blacklist(BST* &root,string ip,BST &bst){
    if(root==NULL){
        root=new BST(ip);
        return;
    }
    if(!bst.search(root,ip))
        root=bst.insert(root,ip);
}

// Automatic response based on severity
void Auto_Response(int p,string ip,BST* &blacklist,BST &bst){
    if(p>=4)
        Add_To_Blacklist(blacklist,ip,bst);
}

// Save blacklist to file
void Save_Blacklist(BST* root,ofstream &out){
    if(root==NULL)
        return;
    Save_Blacklist(root->left,out);
    out<<root->data<<endl;
    Save_Blacklist(root->right,out);
}

// Check if IP is whitelisted
bool Is_Whitelisted(BST* root,string ip,BST &bst){
    if(root==NULL)
        return false;
    return bst.search(root,ip);
}

int main(){
    Logs* head=NULL;           // Head of log list
    Logs logObj("","","",0);
    Stack sqlStack;            // Stack for SQL checks
    BST bstObj("");
    BST* blacklist=NULL;
    BST* whitelist=NULL;
    MaxHeap alertHeap;         // Heap for alerts
    AlertHistory* alertHistory=NULL;
    Queue logQueue;            // Queue for incoming logs

    // Predefined trusted IPs
    whitelist=bstObj.insert(whitelist,"127.0.0.1");
    whitelist=bstObj.insert(whitelist,"192.168.0.1");

    int globalTime=0;
    int sqlCount=0,bruteCount=0,portScanCount=0,ddosCount=0;

    ifstream file("logs.txt");
    string type,data,ip;

    // Read logs from file
    while(file>>type>>data>>ip){
        globalTime++;
        logQueue.enqueue(type,data,ip,globalTime);
    }

    // Process logs one by one
    while(!logQueue.isEmpty()){
        QueueNode* log=logQueue.dequeue();
        logObj.insert_Logs_AT_End(&head,log->type,log->data,log->ip,log->timestamp);

        if(Is_Whitelisted(whitelist,log->ip,bstObj))
            continue;   // Skip trusted IPs

        if(log->type=="SQL_PAYLOAD" && Detect_SQL_Injection(sqlStack,log->data)){
            sqlCount++;
            alertHeap.insertAlert(5,"SQL Injection from IP: "+log->ip);
            Add_Alert_History(alertHistory,"SQL Injection: "+log->ip);
            Auto_Response(5,log->ip,blacklist,bstObj);
        }

        if(log->type=="LOGIN_FAIL"){
            if(Detect_Brute_Force(head,log->ip,log->timestamp)){
                bruteCount++;
                alertHeap.insertAlert(4,"Brute Force from IP: "+log->ip);
                Add_Alert_History(alertHistory,"Brute Force: "+log->ip);
                Auto_Response(4,log->ip,blacklist,bstObj);
            }
            if(Detect_DDoS(head,log->ip,log->timestamp)){
                ddosCount++;
                alertHeap.insertAlert(5,"DDoS from IP: "+log->ip);
                Add_Alert_History(alertHistory,"DDoS: "+log->ip);
                Auto_Response(5,log->ip,blacklist,bstObj);
            }
        }

        if(log->type=="PORT_ACCESS"){
            if(Detect_Port_Scan(head,log->ip,log->timestamp)){
                portScanCount++;
                alertHeap.insertAlert(4,"Port Scan from IP: "+log->ip);
                Add_Alert_History(alertHistory,"Port Scan: "+log->ip);
                Auto_Response(4,log->ip,blacklist,bstObj);
            }
            if(Detect_DDoS(head,log->ip,log->timestamp)){
                ddosCount++;
                alertHeap.insertAlert(5,"DDoS from IP: "+log->ip);
                Add_Alert_History(alertHistory,"DDoS: "+log->ip);
                Auto_Response(5,log->ip,blacklist,bstObj);
            }
        }
    }

    int choice;
    do{
        cout<<"\n========================================\n";
        cout<<"        INTRUSION DETECTION SYSTEM\n";
        cout<<"========================================\n";
        cout<<" 1. Show All Logs\n";
        cout<<" 2. Show Alerts\n";
        cout<<" 3. Show Blacklist\n";
        cout<<" 4. Dashboard Summary\n";
        cout<<" 5. Show Whitelisted IPs\n";
        cout<<" 6. Exit\n";
        cout<<"----------------------------------------\n";
        cout<<" Enter choice: ";
        cin>>choice;

        if(choice==1)
            logObj.Display_All_Logs(head);

        else if(choice==2){
            cout<<"\n========================================\n";
            cout<<"          SECURITY ALERTS\n";
            cout<<"========================================\n";
            while(!alertHeap.isEmpty()){
                Alert a=alertHeap.extractMax();
                cout<<" [PRIORITY "<<a.priority<<"] "<<a.message<<endl;
            }
            cout<<"========================================\n";
        }

        else if(choice==3){
            cout<<"\n========================================\n";
            cout<<"          BLACKLISTED IPs\n";
            cout<<"========================================\n";
            bstObj.inorder(blacklist);
            cout<<"\n========================================\n";
        }

        else if(choice==4){
            cout<<"\n========================================\n";
            cout<<"             IDS DASHBOARD\n";
            cout<<"========================================\n";
            cout<<" Total Logs        : "<<logObj.Count_Total_Logs(head)<<endl;
            cout<<" SQL Attacks       : "<<sqlCount<<endl;
            cout<<" Brute Force       : "<<bruteCount<<endl;
            cout<<" Port Scans        : "<<portScanCount<<endl;
            cout<<" DDoS Attempts     : "<<ddosCount<<endl;
            cout<<"========================================\n";
        }

        else if(choice==5){
            cout<<"\n========================================\n";
            cout<<"          WHITELISTED IPs\n";
            cout<<"========================================\n";
            bstObj.inorder(whitelist);
            cout<<"\n========================================\n";
        }

    }while(choice!=6);

    ofstream out("blacklist.txt");
    Save_Blacklist(blacklist,out);
    out.close();

    return 0;
}
