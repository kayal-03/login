from flask import Flask, render_template, redirect, url_for, flash, request, session
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField, IntegerField
from wtforms.validators import DataRequired, Length, EqualTo, NumberRange
from sqlalchemy import create_engine, MetaData, Table, Column, String, Integer
from sqlalchemy.orm import sessionmaker
from werkzeug.security import generate_password_hash, check_password_hash

url = "mysql+mysqldb://root:kayal2803@localhost:3306/fun"


engine = create_engine(url)
meta = MetaData() 


user_tb = Table("users", meta,  
                Column("id", Integer, primary_key=True),
                Column("username", String(50), unique=True),
                Column("password_hash", String(512)), 
                Column("name", String(20)),
                Column("age", Integer)
                )


meta.drop_all(engine)
meta.create_all(engine)


app = Flask(__name__)
app.config["SECRET_KEY"] = "12345"


Session = sessionmaker(bind=engine)


class RegistrationForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired(), Length(min=4, max=50)])
    password = PasswordField("Password", validators=[DataRequired(), Length(min=6)])
    confirm_password = PasswordField("Confirm Password", validators=[DataRequired(), EqualTo("password")])
    name = StringField("Name:", validators=[DataRequired(), Length(min=5, max=20)])
    age = IntegerField("Age:", validators=[DataRequired(), NumberRange(min=18)])

    submit = SubmitField("Register")


class LoginForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired()])
    password = PasswordField("Password", validators=[DataRequired()])
    submit = SubmitField("Login")


@app.route("/", methods=["GET", "POST"])
def register():
    form = RegistrationForm()
    if form.validate_on_submit():
        session_db = Session()
        username = form.username.data
        password = form.password.data
        name = form.name.data
        age = form.age.data


        hashed_password = generate_password_hash(password)  

        new_user = {
            "username": username,
            "password_hash": hashed_password,
            "name": name,
            "age": age
        }

        try:
            insert_data = user_tb.insert().values(new_user)
            session_db.execute(insert_data)
            session_db.commit()
            flash("Registration successful! Please log in.", "success")
            return redirect(url_for("login"))  
        except Exception as err:
            session_db.rollback()
            flash(f"Error occurred during registration: {err}", "danger")
        finally:
            session_db.close()

    return render_template("register.html", form=form)



@app.route("/login", methods=["GET", "POST"])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        session_db = Session()
        username = form.username.data
        password = form.password.data

        try:
            user = session_db.execute(user_tb.select().where(user_tb.c.username == username)).fetchone()
            if user and check_password_hash(user.password_hash, password): 
                session["username"] = username  
                flash("Login successful!", "success")
                return redirect(url_for("dashboard"))
            else:
                flash("Login failed. Invalid username or password.", "danger")
        except Exception as err:
            print(f"login error {err}")
            flash(f"Error occurred during login: {err}", "danger")
        finally:
            session_db.close()

    return render_template("login.html", form=form)


@app.route("/dashboard")
def dashboard():
    if "username" in session:
        username = session["username"]
        session_db = Session()
        try:
          user = session_db.execute(user_tb.select().where(user_tb.c.username == username)).fetchone()
          return render_template("dashboard.html", username=username, user=user) # Passing user

        except Exception as e:
            return f"Error fetching profile : {e}"

        finally:
            session_db.close()


    else:
        flash("Please log in to access the dashboard.", "warning")
        return redirect(url_for("login"))


@app.route("/logout")
def logout():
    session.pop("username", None)  
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))



if (__name__) == ("__main__"):
    app.run(debug=True)


